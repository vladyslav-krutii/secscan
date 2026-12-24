# SecScan: що зроблено і чому

Цей файл — конспект для навчання й підготовки до співбесіди. Після кожного
коміту сюди додається запис: що зроблено, кілька питань «як на співбесіді»
і посилання на офіційну документацію.

---

## Фаза 0 — базовий проєкт (470662c … 04bc721)

**Що і навіщо.** Зробили FastAPI-сервіс `/scan`, який перевіряє HTTP security
headers сайту й ставить оцінку від A до F. Навколо нього побудували повний
DevOps-конвеєр:
- Dockerfile у два етапи (multi-stage), застосунок працює не від root;
- docker-compose з Prometheus і Grafana;
- маніфести Kubernetes, перевірені в кластері kind;
- CI в GitHub Actions: ruff → pytest → збірка → Trivy → push у GHCR.

**Питання.**
- *Навіщо multi-stage Dockerfile?* — У фінальний образ потрапляють тільки venv
  і код, без компіляторів і кешу pip. Образ виходить меншим, і в ньому менше
  вразливостей.
- *Чому контейнер працює не від root?* — Якщо застосунок зламають, нападник
  отримає права звичайного користувача, а не root усередині контейнера. Це
  ускладнює втечу з контейнера.
- *Навіщо `/metrics`?* — Prometheus періодично забирає метрики (pull-модель),
  а Grafana будує з них графіки. Так видно навантаження й помилки без
  читання логів.

**Документація.**
- https://docs.docker.com/build/building/best-practices/
- https://prometheus.github.io/client_python/
- https://grafana.com/docs/grafana/latest/administration/provisioning/
- https://kubernetes.io/docs/tasks/configure-pod-container/security-context/
- https://kind.sigs.k8s.io/

---

## Фаза 1 — SSRF у `/scan` (453f7dc, f84f1df, 352f4a6)

**Що і навіщо.** Сканер ходив за будь-якою URL, тому через нього можна було
дістатися до внутрішніх адрес: `127.0.0.1`, `169.254.169.254` (метадані
хмари), локальної мережі. Тепер кожен крок запиту, включно з кожним
редиректом, перевіряється так:
- дозволені тільки http/https і порти 80/443;
- DNS-ім'я резолвиться, і IP має бути публічним (allowlist через
  `ipaddress.is_global`);
- з'єднання «прибите» до вже перевіреного IP, тому DNS rebinding не працює.

**Питання.**
- *Що таке SSRF?* — Server-Side Request Forgery: нападник змушує сервер
  зробити запит туди, куди сам нападник дістатися не може (внутрішня мережа,
  cloud metadata).
- *Чому allowlist, а не blocklist?* — Blocklist завжди щось пропустить: IPv6,
  IPv4-mapped адреси, NAT64, десятковий запис IP. Allowlist пропускає тільки
  те, що гарантовано публічне.
- *Що таке DNS rebinding і як ми від нього захищені?* — Ім'я спершу резолвиться
  в публічний IP і проходить перевірку, а при наступному запиті вже вказує на
  внутрішній. Ми підключаємося саме до перевіреного IP, а ім'я передаємо в
  `Host` і SNI.

**Документація.**
- https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- https://docs.python.org/3/library/ipaddress.html
- https://www.python-httpx.org/advanced/transports/

---

## Фаза 2 — захист від зловживань (cd5f592 … 18ea0c5)

**Що і навіщо.** Без обмежень сканер можна використати для DoS або як
«безкоштовний проксі». Додали чотири захисти, у такому порядку:
1. rate limit: 10 запитів за хвилину на IP → відповідь 429;
2. ліміт одночасних сканів → 503;
3. загальний дедлайн на скан → 504;
4. метрики для кожного з цих випадків.

IP клієнта беремо з `X-Forwarded-For` тільки тоді, коли запит прийшов від
довіреного проксі.

**Питання.**
- *Чому не можна просто довіряти `X-Forwarded-For`?* — Клієнт може записати
  туди будь-що й так обійти rate limit. Довіряти цьому заголовку можна тільки
  тоді, коли його поставив наш власний проксі.
- *Яке обмеження має in-memory лімітер?* — Кожна репліка рахує запити окремо,
  тож при N подах ліміт фактично стає N×. Рішення — спільне сховище,
  наприклад Redis.
- *Чим відрізняються 429, 503 і 504?* — 429: цей клієнт робить забагато
  запитів. 503: сервер зараз зайнятий. 504: цільовий сайт не відповів
  вчасно.

**Документація.**
- https://slowapi.readthedocs.io/
- https://limits.readthedocs.io/
- https://docs.python.org/3/library/asyncio-task.html#asyncio.timeout
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For

---

## Фаза 3 — оцінка за значенням заголовків (09e5db3 … 124ce1d)

**Що і навіщо.** Раніше заголовок отримував бали, щойно був присутній.
Наприклад, `HSTS: max-age=0` теж давав бали, хоча фактично вимикає HSTS.
Тепер у `app/rules.py` є чисті функції `значення → (частка балів 0..1,
список проблем)` для всіх шести заголовків. CSP `frame-ancestors` має
пріоритет над X-Frame-Options. У Grafana додали панелі для 429/503/504/SSRF.

**Питання.**
- *Чому правила — це чисті функції?* — Вони не мають побічних ефектів, тож їх
  легко тестувати окремо від мережі, і кожне правило можна перевірити своїм
  unit-тестом.
- *Що поганого в `'unsafe-inline'` у CSP?* — Він дозволяє будь-який inline
  JavaScript, а саме від такого XSS CSP і має захищати. Винятки — nonce або
  hash у тій самій директиві.
- *Чому `frame-ancestors` важливіший за X-Frame-Options?* — Так визначає
  специфікація CSP3, і браузери ігнорують XFO, коли є `frame-ancestors`. До
  того ж він гнучкіший: дозволяє задати список дозволених джерел.

**Документація.**
- https://www.rfc-editor.org/rfc/rfc6797
- https://www.w3.org/TR/CSP3/
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy
- https://owasp.org/www-project-secure-headers/

---

## Фаза 4, slice 1 — supply-chain перевірки в CI

### c29a066 — actions запінені по SHA, мінімальні права

**Що і навіщо.** Тег на кшталт `@v4` можна пересунути на інший код. Саме так
19.03.2026 зламали `aquasecurity/trivy-action`: майже всі теги перенаправили
на код, який крав секрети з CI. Повний SHA коміту змінити неможливо.

Ще дві зміни:
- `permissions: {}` для всього workflow, і кожен job отримує тільки потрібні
  йому права;
- `persist-credentials: false`, щоб токен не лишався в `.git/config`.

Нові мажорні версії actions працюють на Node 24, тож зникли попередження про
Node 20.

**Питання.**
- *Як оновлювати запінені SHA?* — Через Dependabot (`github-actions`
  ecosystem). Він оновлює SHA і коментар `# vX.Y.Z` разом.
- *Що дає `permissions: {}`?* — `GITHUB_TOKEN` без прав. Якщо крок зламають,
  нападник не зможе ні пушити, ні змінювати релізи.
- *Чи безпечно запінити тег Docker-образу?* — Ні, тег Docker теж змінний.
  Пінимо `image:tag@sha256:digest`.

**Документація.**
- https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions
- https://docs.github.com/en/actions/writing-workflows/workflow-syntax-for-github-actions#permissions
- https://www.aquasec.com/blog/trivy-supply-chain-attack/

### 83b8246 — Gitleaks (секрети) і Semgrep (SAST)

**Що і навіщо.**
- Gitleaks проходить **всю історію git** (`fetch-depth: 0`) і шукає ключі,
  токени та паролі. Секрет, видалений у новому коміті, все одно лишається в
  історії.
- Semgrep — статичний аналіз коду (SAST) за наборами правил для Python,
  Dockerfile і GitHub Actions.

Обидва запускаються як контейнери, запінені по digest. Образ збирається
тільки якщо обидві перевірки пройшли.

**Питання.**
- *Що робити, якщо секрет потрапив у git?* — Спершу **відкликати й замінити**
  секрет, і тільки потім чистити історію. Він уже міг бути скопійований.
- *SAST чи DAST?* — SAST читає код без запуску. DAST атакує застосунок, що
  працює. Вони доповнюють одне одного.
- *Чому `--metrics=off`?* — Щоб Semgrep не надсилав телеметрію назовні з CI.

**Документація.**
- https://github.com/gitleaks/gitleaks
- https://semgrep.dev/docs/cli-reference
- https://semgrep.dev/explore

### 53a1a8d — Trivy 0.76.2 + SARIF у вкладку Security

**Що і навіщо.** Trivy сканує готовий образ: пакети ОС і Python-бібліотеки.
Результати HIGH/CRITICAL йдуть у форматі SARIF у GitHub code scanning, де їх
видно як alerts, з історією та статусами. Гейт, як і раніше, валить збірку
тільки на CRITICAL. Для завантаження потрібне право
`security-events: write`.

**Питання.**
- *Що таке SARIF?* — Стандартний JSON-формат результатів статичного аналізу.
  Його розуміють GitHub, IDE та інші інструменти.
- *Навіщо `--ignore-unfixed`?* — Щоб не блокувати збірку через вразливості,
  для яких ще не існує виправлення. Їх видно, але вони не ламають конвеєр.
- *Чому гейт тільки на CRITICAL?* — Це компроміс між безпекою і швидкістю
  розробки. HIGH видно у вкладці Security, і їх виправляють планово.

**Документація.**
- https://trivy.dev/latest/docs/
- https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github

### eb23d06 — pip-audit (вразливі залежності)

**Що і навіщо.** pip-audit перевіряє Python-залежності за базою вразливостей
PyPI/OSV. Trivy бачить тільки те, що вже лежить в образі. pip-audit
перевіряє ще й dev-залежності (pytest, ruff) і працює до збірки образу.
Першим запуском знайшов 16 вразливостей: у starlette 0.41.3 (приходить
транзитивно через fastapi) і в pytest 8.3.4.

**Розбір job'а по рядках.**

| Рядок | Що робить і навіщо |
|---|---|
| `deps:` | Ідентифікатор job'а; на нього посилається `needs:`. |
| `name: Dependencies (pip-audit)` | Назва, яку видно в інтерфейсі GitHub. |
| `runs-on: ubuntu-latest` | Чиста одноразова VM від GitHub для кожного запуску. |
| `permissions: contents: read` | Токен може тільки читати код. Job нічого не пушить і не пише в Security, тож інші права дали б нападнику зайві можливості, якби крок зламали. |
| `actions/checkout@<sha>` | Завантажує код репозиторію. SHA, а не тег, бо SHA неможливо підмінити. |
| `persist-credentials: false` | Інакше checkout зберігає `GITHUB_TOKEN` у `.git/config`, і будь-яка наступна команда (наприклад, шкідливий пакет під час `pip install`) могла б його прочитати. |
| `actions/setup-python@<sha>`, `python-version: "3.12"` | Та сама версія Python, що в образі, тому залежності резолвляться однаково. |
| `pip install pip-audit==2.10.1` | Точна версія інструмента: збірка відтворювана, і нова версія не підтягнеться сама. |
| `pip-audit ... -r requirements.txt -r requirements-dev.txt` | Перевіряє обидва файли залежностей. |
| `--strict` | Валить збірку також тоді, коли якийсь пакет не вдалося перевірити (а не тихо пропускає його). |
| `--desc` | Додає опис кожної вразливості в лог. |
| `needs: [..., deps]` у `build-scan-push` | Образ не збирається й не пушиться, поки залежності не чисті. |

**Як pip-audit знаходить транзитивні залежності.** З `-r` він створює
тимчасове ізольоване середовище й просить pip **розв'язати повне дерево
залежностей**. У нас `fastapi==0.115.6` вимагає `starlette`, pip обирає
конкретну версію (0.41.3), і pip-audit перевіряє кожен пакет у цьому дереві,
а не тільки рядки з файлу.

**Чому збірка падає.** Якщо знайдено хоч одну відому вразливість, pip-audit
завершується з кодом виходу 1. GitHub Actions вважає будь-який ненульовий код
помилкою кроку, тому job стає червоним, а залежний `build-scan-push`
пропускається.

**Питання.**
- *Що таке транзитивна залежність?* — Залежність нашої залежності. Ми не
  писали `starlette` у requirements, але отримали його через fastapi.
- *Чим pip-audit відрізняється від Trivy?* — pip-audit перевіряє файли
  залежностей до збірки, включно з dev-пакетами. Trivy перевіряє готовий
  образ, включно з пакетами ОС.
- *Коли можна використати `--ignore-vuln`?* — Тільки з причиною (вразливий
  код не викликається, виправлення немає) і з датою, коли переглянути. Інакше
  це просто приховування проблеми.

**Документація.**
- https://github.com/pypa/pip-audit
- https://osv.dev/
- https://docs.github.com/en/actions/writing-workflows/workflow-syntax-for-github-actions#jobsjob_idneeds
- https://github.com/actions/checkout#usage

### edfbf21 — бамп FastAPI 0.165.0 (Starlette 1.10) і dev-інструментів

**Що і навіщо.** Вразливий starlette 0.41.3 приходив транзитивно через
`fastapi==0.115.6`. Запінити тільки starlette не вийде: стара FastAPI
обмежує його версію зверху. Тому оновили саму FastAPI. Перед бампом
перевірили, що slowapi 0.1.10 сумісна зі Starlette 1.x: відомі issues
стосуються `app.route` і `default_limits` + middleware, а ми використовуємо
тільки декоратор на роуті. Цикл RED → GREEN:
- RED: pip-audit знаходив вразливості;
- GREEN: 188 тестів пройшли, ruff чистий, pip-audit без знахідок.

**Питання.**
- *Як безпечно оновити мажорну версію бібліотеки?* — Прочитати changelog і
  відкриті issues, оновити в окремому коміті й прогнати всі тести. Тести —
  це страховка, без них такий бамп — лотерея.
- *Чому всі версії запінені точно (`==`)?* — Збірка відтворювана: сьогодні й
  через місяць ставляться ті самі пакети. Оновлення приходять явно, через
  Dependabot і тести.
- *Чому DoS-вразливість у вебфреймворку — це HIGH?* — Один запит може
  «покласти» сервіс для всіх. Для банку недоступність — це прямі збитки.

**Документація.**
- https://github.com/fastapi/fastapi/releases
- https://github.com/Kludex/starlette/releases
- https://github.com/laurentS/slowapi/issues/271
- https://github.com/laurentS/slowapi/issues/281

### f3ee57b — базовий образ запінений по digest, без pip/setuptools

**Що і навіщо.** `python:3.12-slim` — це змінний тег: сьогодні й завтра він
може вказувати на різні образи. Тепер `FROM python:3.12-slim@sha256:...`, і
збірка відтворювана. Dependabot (ecosystem `docker`) пропонує PR, коли
виходить новий digest, і так приходять виправлення пакетів ОС.
pip і setuptools видалені з runtime: у продакшені їм нема чого робити, а
setuptools мав CVE. Trivy позначив starlette- і setuptools-CVE як fixed.

**Питання.**
- *Тег чи digest — що краще?* — Digest дає відтворюваність і захист від
  підміни, але сам не оновлюється. Тому digest завжди йде в парі з
  Dependabot або Renovate.
- *Навіщо прибирати pip з runtime-образу?* — Якщо нападник отримає виконання
  коду, без pip йому важче доставити свої інструменти. До того ж менше
  пакетів — менше CVE.
- *Чому zlib досі вразливий?* — Виправлення є в Debian, але офіційний образ
  Python ще не перезібрали з ним. Варіанти: чекати новий digest або зробити
  `apt-get upgrade` цього пакета в Dockerfile; останнє ціною
  відтворюваності.

**Документація.**
- https://docs.docker.com/reference/dockerfile/#from
- https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference#package-ecosystem-
- https://hub.docker.com/_/python

### Закриті Dependabot PR (#1–#5, #7–#10, #12, #13)

**Що і навіщо.** Старі PR пропонували бамп тегів (`@v4 → @v7`) і пакетів,
які ми вже оновили власними комітами. #13 (Python 3.15) закрили свідомо: це
занадто великий стрибок для одного кроку. Після закриття Dependabot більше не
пропонує ту саму версію, а нові версії пропонуватиме як завжди.

**Питання.**
- *Чому не змерджити PR від Dependabot як є?* — Вони пропонували теги, а не
  SHA, і кожен оновлював лише один пакет. FastAPI і Starlette треба було
  оновити разом, з перевіркою сумісності.
- *Як обробляти потік Dependabot PR у команді?* — Групувати (`groups:` у
  `dependabot.yml`), автомерджити patch-версії при зеленому CI, а мажорні
  переглядати вручну.

**Документація.**
- https://docs.github.com/en/code-security/dependabot/working-with-dependabot/managing-pull-requests-for-dependency-updates

### Прийняття ризику zlib1g (.trivyignore з терміном дії)

**Що і навіщо.** Для zlib1g CVE-2026-85091 виправлення вже є в Debian, але
офіційний образ Python ще не перезібраний. Ми не латаємо образ через
`apt-get upgrade`, а **свідомо приймаємо ризик на обмежений час**:
- запис у `.trivyignore` з причиною і `exp:2026-12-10`, після цієї дати Trivy
  знову показує знахідку;
- таблиця в SECURITY.md, розділ «Accepted risks».

Це не «сховати вразливість», а задокументоване рішення з дедлайном.

**Питання.**
- *Чим risk acceptance відрізняється від ігнорування?* — У прийняття ризику
  є причина, відповідальний, дата перегляду і запис у документації.
  Ігнорування без терміну — це технічний борг, який ніхто не перевірить.
- *Чому б не `apt-get upgrade` у Dockerfile?* — Тоді результат збірки
  залежить від стану Debian-репозиторію в момент збірки, і два білди з
  одного коміту можуть відрізнятися. Digest-пін дає відтворюваність.
- *Що станеться 2026-12-10?* — Ігнор перестане діяти, знахідка знову
  з'явиться у вкладці Security, і ми вирішимо: оновити digest або продовжити
  прийняття з новою причиною.

**Документація.**
- https://trivy.dev/latest/docs/configuration/filtering/
- https://security-tracker.debian.org/tracker/

### Live check після бампу + порт Grafana через змінну

**Що і навіщо.** Тести проходили, але треба було перевірити, що на справжньому
Docker-стеку все працює з новими FastAPI і Starlette. Результати:
- github.com: оцінка 83, грейд B;
- серія з 12 запитів: 8 разів 200, потім 4 рази 429, тобто slowapi працює і в
  рантаймі;
- Grafana показала 429.

Grafana спершу не стартувала, бо порт 3000 був зайнятий іншим контейнером.
Тому хост-порт тепер `${GRAFANA_PORT:-3000}`.

**Питання.**
- *Навіщо live check, якщо є 188 тестів?* — Тести використовують фейкову
  мережу і TestClient. Live check перевіряє реальний образ, реальну мережу і
  моніторинг: те, що тести не покривають (smoke test).
- *Чому 429 прийшов уже після 8 запитів, а не після 10?* — Ліміт рахується на
  клієнта за ковзне вікно в 1 хвилину. Два попередні запити в цю ж хвилину
  теж зарахувались.
- *Що означає `${GRAFANA_PORT:-3000}`?* — Compose підставляє змінну
  середовища, а якщо вона не задана, то значення за замовчуванням 3000.
  Конфіг один, а кожен розробник може змінити порт у себе.

**Документація.**
- https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/
- https://docs.docker.com/reference/compose-file/services/

### 7021aed: SBOM (Syft) і підпис образу Cosign keyless

**Що і навіщо.**
- **SBOM** (Software Bill of Materials) — це «склад продукту»: список усіх
  пакетів в образі з версіями. Коли з'явиться новий CVE, можна одразу
  дізнатися, чи він нас стосується.
- **Підпис** доводить, що образ зібрав саме наш CI з `main`, а не хтось, хто
  отримав доступ до GHCR.
- **Keyless** означає, що немає приватного ключа, який можна вкрасти.
  GitHub видає OIDC-токен, Sigstore (Fulcio) за ним видає сертифікат на 10
  хвилин, а запис про підпис потрапляє в публічний журнал Rekor.

| Рядок | Що робить / навіщо |
|---|---|
| `needs: build-scan-push` | Підписуємо тільки після тестів, сканів і пушу. |
| `if: github.event_name == 'push'` | На PR образ не пушиться, тож і підписувати нічого. |
| `id-token: write` | Дозволяє отримати OIDC-токен. Є **лише** в цьому джобі: менше місць, звідки можна отримати підпис. |
| `packages: write` | Підпис і атестація зберігаються в GHCR поруч з образом. |
| `REF: image@digest` | Працюємо з digest, а не з тегом: тег можна пересунути на інший образ, digest — ні. |
| `IDENTITY` / `ISSUER` | Кому довіряємо: файл `ci.yml` на `refs/heads/main`, токен від GitHub. |
| `docker login` | Syft і Cosign читають з `~/.docker/config.json` доступ до GHCR. |
| Syft `-o spdx-json` | Генерує SBOM у стандартному форматі SPDX. |
| `upload-artifact` | Зберігає SBOM як файл, який можна завантажити зі сторінки CI. |
| `cosign sign --yes` | Keyless-підпис. `--yes` підтверджує, що запис піде в публічний Rekor. |
| `cosign attest --type spdxjson` | Підписаний SBOM, прив'язаний до цього digest. |
| `cosign verify` / `verify-attestation` | Перевіряємо одразу. Без `--certificate-identity` перевірка б пройшла для **будь-кого**, хто підписав через Sigstore. |

**Питання.**
- *Що таке keyless signing і чим він кращий за ключ?* — Підпис робиться
  короткоживучим сертифікатом, виданим на OIDC-ідентичність CI. Немає
  довгоживучого секрету, який треба зберігати, ротувати і який можна вкрасти.
  Довіра йде від того, хто підписав (workflow + репо + гілка), а прозорість
  дає журнал Rekor.
- *Навіщо `--certificate-identity` при verify?* — Sigstore публічний,
  підписати будь-що може кожен. Без перевірки ідентичності «підписано» нічого
  не означає. Ми перевіряємо, що підписав саме наш workflow на `main`.
- *Навіщо SBOM, якщо є Trivy?* — Trivy дає знімок на момент сканування. SBOM
  лишається з образом, і за ним можна перевірити новий CVE через місяць без
  повторного сканування. Також SBOM вимагають регулятори (EO 14028, EU CRA).
- *Чому підписувати digest, а не тег?* — Тег `latest` змінюється, тому підпис
  тегу нічого не гарантує. Digest — це хеш вмісту.

**Документація.**
- https://docs.sigstore.dev/cosign/signing/signing_with_containers/
- https://docs.sigstore.dev/cosign/verifying/verify/
- https://docs.sigstore.dev/cosign/verifying/attestation/
- https://github.com/anchore/syft
- https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect

### SECURITY.md: виправлена команда `cosign verify`

Дрібний фікс: у прикладі зникли переноси рядків `\`, команда злиплась в один рядок. Тепер `--certificate-identity` вказано точним значенням, без regexp: так простіше і суворіше.

### Скріншот Grafana: захист від зловживань у цифрах

**Що і навіщо.** У README додано `docs/grafana-abuse.png`. Live check
підтверджено метриками: Rate limited (429) = 4, Total scans = 11, помилок 0.
Три запити до `http://prometheus` (внутрішній сервіс) отримали 400, а
Blocked targets (SSRF) = 3. Тобто захист не тільки працює, його ще й видно
в моніторингу.

**Питання.**
- *Навіщо метрики на відмови (429/400), а не тільки на успішні скани?* —
  Різкий ріст 429 або SSRF-блоків означає, що хтось сканує або атакує. На
  такі метрики ставлять алерти: це detection, а не тільки prevention.
- *Чому `http://prometheus` — хороший тест SSRF?* — Це ім'я сервісу у
  внутрішній Docker-мережі. Якби guard його пропустив, нападник побачив би
  внутрішній сервіс через наш API.

**Документація.**
- https://grafana.com/docs/grafana/latest/panels-visualizations/visualizations/stat/

## Фаза 5: Kubernetes hardening

### CI: один build, сканується і підписується той самий digest

**Що і навіщо.** Раніше Trivy сканував локальну збірку, а потім push-крок
збирав образ ще раз. Шари бралися з кешу, тож образ, найімовірніше, був той
самий, але гарантії не було: **підписували не той digest, який сканували**.
Тепер на push у `main`:

1. Образ збирається **один раз** і пушиться лише з тегом `:<sha>`.
2. Trivy сканує `image@digest` прямо з GHCR (`--image-src remote`).
3. `sbom-sign` підписує і атестує **цей самий** digest.
4. Лише після успішного `cosign verify` тег `:latest` переставляється на
   цей digest (`docker buildx imagetools create`: без перезбирання,
   тільки новий тег у реєстрі).

На PR нічого не пушиться: збірка `load: true` і скан локально, як і раніше.

Якщо Trivy знайде CRITICAL, образ `:<sha>` вже лежить у GHCR, але він **не
підписаний** і `:latest` на нього не вказує. Kyverno в кластері (далі в цій
фазі) не пустить непідписаний образ, тож задеплоїти його не вийде.

**Питання.**
- *Чому важливо сканувати і підписувати один і той самий digest?* — Підпис
  означає «цей артефакт пройшов наші перевірки». Якщо перевірявся інший
  build, підпис бреше. Будь-яка відмінність (новий базовий шар, інша версія
  пакета з кешу) і вразливий образ отримає «чистий» підпис.
- *Чому `:latest` переставляється в самому кінці?* — Тег — це вказівник,
  яким користуються люди (`docker compose pull`). Він має вказувати тільки на
  образ, що пройшов всі ворота. Незмінний `:<sha>` можна пушити раніше: на
  нього ніхто не посилається випадково.
- *Чим `imagetools create --tag` кращий за `docker tag && docker push`?* —
  Він працює прямо в реєстрі, копіює лише маніфест. Digest гарантовано той
  самий, бо нічого не збирається і не завантажується локально.

**Документація.**
- https://trivy.dev/latest/docs/target/container_image/#container-registry
- https://docs.docker.com/reference/cli/docker/buildx/imagetools/create/
- https://docs.docker.com/build/ci/github-actions/push-multi-registries/

### Kustomize: base + overlay для kind, деплой за digest, захищений pod

**Що і навіщо.** Плоскі маніфести `k8s/*.yaml` замінено на Kustomize:

- `k8s/namespace/` — Namespace з **Pod Security Admission `restricted`**
  (`enforce`). API server сам відхиляє pod, що запускається від root, з
  capabilities, hostPath, hostNetwork тощо. `enforce-version: v1.36`
  закріплено: оновлення кластера не змінить правила тихо.
- `k8s/base/` — загальне для будь-якого кластера: ServiceAccount,
  Deployment, Service, PodDisruptionBudget.
- `k8s/overlays/kind/` — тільки те, що специфічне для середовища: **digest**
  образу, який підписав CI (`images: digest:`). Тегу `:latest` більше немає.

У pod:

| Що | Навіщо |
|---|---|
| Свій ServiceAccount + `automountServiceAccountToken: false` | Додаток не ходить в API Kubernetes, тому токен не монтується: якщо pod зламають, красти нічого. |
| `enableServiceLinks: false` | Без змінних `<SVC>_SERVICE_HOST` для всіх сервісів: менше підказок про внутрішню мережу. |
| `runAsNonRoot`, uid/gid 10001, seccomp `RuntimeDefault` | Вимоги `restricted`; seccomp обрізає небезпечні syscalls. |
| `readOnlyRootFilesystem`, `drop: ALL`, без privilege escalation | Нападник не може дописати файли чи отримати root-можливості. `/tmp` — маленький `emptyDir` 16 Mi. |
| requests/limits (CPU, пам'ять, ephemeral-storage) | Один pod не з'їсть вузол; ліміт диска захищає від заповнення `/tmp`. |
| startup/liveness/readiness probes | startup дає час стартувати, readiness прибирає pod з Service, поки він не готовий, liveness перезапускає завислий. |
| 2 репліки, `topologySpreadConstraints`, PDB `minAvailable: 1`, `maxUnavailable: 0` | `kubectl drain` чи оновлення не покладуть сервіс повністю. |

Перевірено на `kind-k8s-lab`: 2/2 Running, образ
`ghcr.io/vladyslav-krutii/secscan@sha256:e200399…`, PSA пропустив.

**Питання.**
- *Чому деплоїти за digest, а не за тегом?* — Тег — змінний вказівник:
  `latest` сьогодні й завтра можуть бути різними образами, а різні вузли
  можуть мати різні версії в кеші. Digest — хеш вмісту: завжди той самий
  образ, саме той, що сканували і підписали.
- *Що таке Pod Security Admission і чим він відрізняється від Kyverno?* —
  PSA вбудований в API server і має три фіксовані профілі (privileged,
  baseline, restricted), вмикається міткою на namespace. Kyverno — окремий
  admission webhook з довільними правилами (наприклад, перевірка підпису).
  PSA — базова гігієна, Kyverno — політики організації.
- *Навіщо PodDisruptionBudget?* — Він обмежує **добровільні** порушення
  (drain, autoscaler): Kubernetes не виселить pod, якщо лишиться менше
  `minAvailable`. Від падіння вузла він не рятує, для цього репліки й spread.

**Документація.**
- https://kubernetes.io/docs/concepts/security/pod-security-admission/
- https://kubernetes.io/docs/concepts/security/pod-security-standards/
- https://kubectl.docs.kubernetes.io/references/kustomize/kustomization/images/
- https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#opt-out-of-api-credential-automounting
- https://kubernetes.io/docs/tasks/run-application/configure-pdb/

### NetworkPolicy: default deny + egress лише DNS і публічний 80/443

**Що і навіщо.** Два правила в `k8s/base/networkpolicy.yaml`:

1. `default-deny-all`: у namespace ніхто нічого не шле і не приймає, якщо
   інше правило цього явно не дозволяє.
2. `secscan-egress`: pod сканера може тільки
   - DNS (UDP/TCP 53) до pod'ів `kube-dns` у `kube-system`;
   - TCP 80/443 на `0.0.0.0/0` **крім** приватних діапазонів. У kind до них
     входять pod CIDR `10.244.0.0/16`, Service CIDR `10.96.0.0/16` (тут живе
     API server `10.96.0.1`) і мережа вузлів `172.19.0.0/16`. Також виключено
     `100.64/10`, `127/8` і link-local `169.254/16`, де хмарні метадані
     `169.254.169.254`.

Це **другий шар захисту від SSRF**. Навіть якби guard у коді мав баг і
пропустив `http://10.96.0.1`, мережа такий пакет не донесе. Defense in depth:
код і інфраструктура захищають незалежно одне від одного.

**Ingress (вхід).** У базі правил для ingress немає, тому вхід заборонений
повністю. Але `kubectl port-forward` працює: kubelet і container runtime
підключаються до порту **зсередини мережевого namespace pod'а** (через
loopback), трафік не йде через мережу pod'ів, і NetworkPolicy його не бачить.
Probes kubelet іде з самого вузла, а Calico трафік від свого вузла завжди
пропускає.

Для справжнього ingress є `k8s/components/ingress` (Kustomize component):
Ingress, правило «вхід на 8000 тільки від pod'ів ingress-nginx» і
`SECSCAN_TRUSTED_PROXIES=10.244.0.0/16`. Довіряти X-Forwarded-For від усього
pod CIDR безпечно **лише разом** із цим правилом: інші pod'и просто не можуть
підключитися, щоб підробити заголовок. У базі (port-forward)
`SECSCAN_TRUSTED_PROXIES` порожній: проксі немає, тож заголовку ніхто не
довіряє.

**Контрольний експеримент.** Без обох політик той самий pod **досягає**
`10.96.0.1:443` (OPEN), з політиками — timeout. Отже блокує саме наша
політика. Pod'и в `demo` закриті ще й власним default-deny лабораторії, а
`169.254.169.254` у kind нікого немає (refused). Ці дві перевірки мають сенс
у хмарі.

**Питання.**
- *Навіщо NetworkPolicy, якщо SSRF уже закрито в коді?* — Код може мати баг
  (DNS rebinding, новий формат IP, бібліотека змінила поведінку). Мережевий
  шар не залежить від коду програми, і помилка в одному місці не дає повного
  доступу. Це defense in depth.
- *Чому `kubectl port-forward` працює попри deny-all ingress?* — NetworkPolicy
  фільтрує трафік мережею pod'ів. Port-forward іде через API server → kubelet
  → runtime, який підключається до порту всередині netns pod'а через
  localhost. Тому доступ до port-forward треба контролювати через RBAC
  (`pods/portforward`), а не через NetworkPolicy.
- *Чому NetworkPolicy не працює в «голому» kind?* — NetworkPolicy — це лише
  API-об'єкт. Застосовує його CNI-плагін. Стандартний kindnet цього не вміє,
  потрібен Calico або Cilium. Без них політику буде створено, але вона нічого
  не блокуватиме: небезпечно, бо виглядає як захист.

**Документація.**
- https://kubernetes.io/docs/concepts/services-networking/network-policies/
- https://docs.tigera.io/calico/latest/network-policy/get-started/kubernetes-policy/kubernetes-network-policy
- https://kubectl.docs.kubernetes.io/guides/config_management/components/
- https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources

### Kyverno: у namespace `secscan` запускаються лише образи, підписані нашим CI

**Що і навіщо.** `k8s/policy/verify-image-signature.yaml` описує
`NamespacedImageValidatingPolicy` (Kyverno 1.20, CEL, `policies.kyverno.io/v1`).
Під час створення pod Kyverno перевіряє **кожен** образ (`glob: "*"`):

- підпис Cosign keyless, де в сертифікаті Fulcio **точна** ідентичність
  `https://github.com/vladyslav-krutii/secscan/.github/workflows/ci.yml@refs/heads/main`
  і issuer `https://token.actions.githubusercontent.com`; запис має бути в
  Rekor;
- образ указано **за digest** (`verifyDigest: true`);
- `failurePolicy: Fail`: якщо Kyverno недоступний або не зміг перевірити,
  pod не пропускається (fail closed).

Policy застосовується **першою** (`kubectl apply -k k8s/policy`, чекаємо
`ready: true`), і лише потім workload. Інакше pod міг би проскочити до того,
як з'явилась перевірка.

**Доказ** (`--dry-run=server`: webhooks відпрацьовують, але нічого не
створюється; pod відповідає PSA, тож відмову дає саме Kyverno):

| Образ | Результат |
|---|---|
| наш `@sha256:e200399…` | admitted |
| `busybox@sha256:…` | denied: `no signatures found` |
| `ghcr.io/sigstore/cosign/cosign@sha256:…` (підписаний, але Sigstore) | denied: `expected SAN …secscan…ci.yml@refs/heads/main, got keyless@projectsigstore…` |
| наш `:latest` | denied: `does not have a digest` |

Третій рядок найважливіший: «підписано» нічого не означає без перевірки
**ким** підписано. Sigstore публічний, підписати може кожен.

**Питання.**
- *Що буде, якщо нападник запушить свій образ у наш GHCR?* — Підписати його
  нашою ідентичністю він не зможе: для цього потрібен OIDC-токен саме нашого
  workflow на `main`, тобто запуск у нашому репо. Kyverno його не пропустить.
  Тому захищати треба ще й сам CI: branch protection, review, pinned actions.
- *Чому `failurePolicy: Fail`, а не `Ignore`?* — `Ignore` означає: Kyverno
  впав — пропускаємо все. Нападнику достатньо покласти webhook. Ціна `Fail`:
  якщо Kyverno лежить, нові pod'и не стартують (але тільки в цьому namespace).
- *Чим перевірка в кластері відрізняється від `cosign verify` у CI?* — CI
  перевіряє, що він щойно підписав правильно. Admission-перевірка захищає
  момент запуску: хто б і як не створив pod (kubectl, Helm, нападник з
  украденим kubeconfig), непідписаний образ не стартує.

**Документація.**
- https://kyverno.io/docs/policy-types/image-validating-policy/
- https://docs.sigstore.dev/certificate_authority/oidc-in-fulcio/
- https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#failure-policy

### Скрипт `k8s-verify.sh`, цілі Makefile, рендер маніфестів у CI

**Що і навіщо.** `scripts/k8s-verify.sh` (`make k8s-verify`) доводить усю
фазу 5 на живому кластері одним запуском:

1. **Додаток працює**: port-forward на Service, скан `https://github.com`
   → 83, B.
2. **Мережа**: сирі TCP-з'єднання **зсередини pod'а** (`kubectl exec … python`),
   в обхід SSRF-guard. Імітуємо баг у коді. API Kubernetes (Service IP і
   справжній endpoint `172.19.0.3:6443`), pod і Service у `demo`,
   `169.254.169.254` → BLOCKED; `github.com:443` → OPEN. Адреси скрипт
   бере з кластера, нічого не захардкоджено.
3. **Admission**: `kubectl run --dry-run=server` з підписаним digest,
   busybox, образом cosign (чужий підпис) і нашим `:latest`.

Скрипт повертає exit 1, якщо хоч одна перевірка впала, тож його можна
запускати в pipeline.

Makefile: `k8s-render`, `k8s-pin` (бере digest, на який указує `:latest`, а
він переставляється тільки після verify в CI), `k8s-policy` (apply +
`kubectl wait` до `ready: true`), `k8s-deploy` (спершу policy), `k8s-verify`,
`k8s-delete`. На Windows `make` немає, тож у README є і прямі команди
`kubectl apply -k`.

CI: у джобі `test` додано `kubectl kustomize` для `k8s/policy` і
`k8s/overlays/kind` + `grep`, що образ указано `@sha256:<64 hex>`. Зламаний
overlay або тег замість digest валять CI ще до деплою.

**Питання.**
- *Чому мережу перевіряємо сирими сокетами, а не через `/scan`?* — Через
  `/scan` ми б перевірили SSRF-guard у коді (400), а не мережу. Мета —
  показати, що другий шар тримає **сам по собі**, навіть коли перший
  зламано.
- *Що таке `--dry-run=server`?* — Запит проходить усю обробку в API server:
  автентифікацію, mutating і validating admission (PSA, Kyverno webhook), але
  об'єкт не зберігається в etcd. Ідеально для тестування політик без
  побічних ефектів.
- *Як довести, що блокує саме NetworkPolicy, а не щось інше?* — Контрольний
  експеримент: прибрати політику, побачити OPEN, повернути, побачити
  BLOCKED. Без контролю «BLOCKED» може бути через DNS, файрвол хоста або
  чужу політику.

**Документація.**
- https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run
- https://kubernetes.io/docs/reference/kubectl/generated/kubectl_kustomize/
- https://kubernetes.io/docs/tasks/access-application-cluster/port-forward-access-application-cluster/

### Фаза 5 завершена: свіжий digest пройшов увесь ланцюжок

**Що і навіщо.** Після зеленого CI для 7edc642 `k8s-pin` узяв новий digest
`sha256:91d9f165…` (`:latest` указує на нього лише після `cosign verify`),
overlay оновлено, rolling update пройшов без простою (`maxUnavailable: 0` +
PDB), і `k8s-verify.sh` знову дав 11/11. Новий підпис з CI пройшов
Kyverno, а не лише старий, перевірений вручну. Отже ланцюжок
**build once → scan → sign → verify → pin → admission** працює від коміту
до pod'а. `scripts/k8s-verify.sh` тепер з бітом виконання в git.

**Питання.**
- *Опиши шлях коду від коміту до pod'а і де він може зламатися.* — Push у
  `main` → тести/SAST/секрети/залежності → одна збірка, push `:<sha>` →
  Trivy по digest → Syft SBOM, Cosign підпис і атестація → verify → `:latest`
  → `k8s-pin` записує digest у Git → `kubectl apply` → PSA і Kyverno
  перевіряють pod → NetworkPolicy обмежує його мережу. Слабкі місця:
  сам CI (хто може пушити в `main`), ручний pin замість GitOps (Argo CD /
  Flux), відсутність SLSA provenance.
- *Чому digest комітиться в Git, а не береться «останній» у кластері?* —
  Git стає джерелом правди: видно, що саме задеплоєно, коли і ким, і відкат —
  це `git revert`. Це основа GitOps.

**Документація.**
- https://opengitops.dev/
- https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#rolling-update-deployment

## Фаза 6: презентація проєкту

### Глибокі розділи винесено з README у `docs/`

**Що і навіщо.** README розрісся до ~400 рядків: рекрутер за 2 хвилини до
суті не дійде. Детальні розділи тепер окремі документи:
`docs/SSRF.md` (write-up, before/after), `docs/ABUSE_PROTECTION.md`,
`docs/KUBERNETES.md` (+ кроки деплою), `docs/GRADING.md` (+ відомі
спрощення з NEXT.md) і новий `docs/SUPPLY_CHAIN.md` (діаграма pipeline,
таблиця jobs «що робить / коли валить збірку», як перевірити підпис).
Заодно виправлено застаріле: «NetworkPolicy is planned» → вже є і
перевірено; приклад github.com тепер B / 83.

**Питання.**
- *Як структурувати документацію проєкту?* — README відповідає на «що це,
  навіщо, як запустити, де докази». Деталі — окремі документи, на які README
  посилається. Кожен документ має одну тему й одного читача.
- *Навіщо таблиця «коли job валить збірку»?* — Gate, який нічого не валить,
  — це звіт, а не контроль. Рецензенту важливо бачити, що саме блокує реліз.

**Документація.**
- https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes
- https://www.writethedocs.org/guide/writing/beginners-guide-to-docs/

### Тест «внутрішній IP тільки в лозі» + перевірки pod у `k8s-verify.sh`

**Що і навіщо.** Під час написання threat model з'ясувалося, що твердження
«внутрішній IP не повертається клієнту» ніде не тестувалося, лише код і
коментар. Новий тест: `internal.example` резолвиться в `10.0.0.5`. Відповідь
400, у тілі IP **немає**, а в полі `reason` лог-запису **є**. Спершу тест
упав, бо IP лежить не в тексті повідомлення, а в структурованому полі
`extra_fields.reason` JSON-логу. Виправлено тест, не код: поведінка
правильна. Тепер 189 тестів.

`k8s-verify.sh` перевіряє ще й **сам pod зсередини**: токена
ServiceAccount немає, запис у `/app` падає (read-only), uid = 10001.
Разом 14 перевірок, 14/14 PASS.

**Питання.**
- *Чому важливо, щоб помилка не містила внутрішній IP?* — Інакше `/scan`
  стає DNS-сканером внутрішньої мережі: нападник дізнається, які імена є
  і куди вони вказують. Оператору ця інформація потрібна, тому вона в лозі.
- *Навіщо перевіряти pod зсередини, якщо є PSA і маніфест?* — Маніфест — це
  намір, а перевірка зсередини показує фактичний стан. Наприклад, токен міг
  би змонтуватися через інший volume або mutating webhook.

**Документація.**
- https://owasp.org/www-community/Improper_Error_Handling
- https://kubernetes.io/docs/tasks/debug/debug-application/get-shell-running-container/

### `docs/THREAT_MODEL.md`: STRIDE з доказами

**Що і навіщо.** Модель загроз за STRIDE по межах довіри: TB1 інтернет →
API, TB2 API → довільний URL, TB3 pod → мережа кластера, TB4–TB6 коміт → CI
→ GHCR → admission. 29 загроз у форматі **загроза → контроль → де → як
перевірено** (назва тесту, CI-gate або розділ `k8s-verify.sh`). Чесно
позначено «review only» там, де автоматичної перевірки немає. Окремо
таблиця прийнятих ризиків з датами перегляду: DNS oracle, лише перший IP,
rate limit у пам'яті, zlib до 2026-12-10, port-forward, IPv6 egress, немає
SLSA, анонімний admin у compose Grafana. Усі назви тестів у документі
перевірені скриптом: вони існують.

**Питання.**
- *Що таке STRIDE?* — Spoofing, Tampering, Repudiation, Information
  disclosure, Denial of service, Elevation of privilege. Чекліст категорій,
  щоб для кожної межі довіри не пропустити тип атаки.
- *Чим threat model корисна, крім документа?* — Вона показує прогалини. Тут
  вона знайшла неперевірене твердження (IP у помилці), і на нього з'явився
  тест. Контроль без доказу — це надія.
- *Що таке прийнятий ризик і як ним керувати?* — Свідоме рішення не
  виправляти зараз: з причиною, власником і датою перегляду. Без дати
  тимчасове виключення стає постійним.

**Документація.**
- https://owasp.org/www-community/Threat_Modeling_Process
- https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- https://owasp.org/www-project-threat-dragon/

### `docs/INTERVIEW.md`: історія проєкту і 20 запитань

**Що і навіщо.** Шпаргалка українською:
- історія на 3 хвилини (проблема → що побудовано → 4 найцікавіші
  знахідки → висновок);
- 20 запитань з короткими відповідями: AppSec, CI/CD, Kubernetes,
  процес;
- сценарій живого демо на 5 хвилин;
- чесний список обмежень.

Відповіді зібрано з Q&A у цьому журналі, тож кожна підкріплена реальним
комітом.

**Питання.**
- *Як розповідати про власні баги на співбесіді?* — Як про знахідки:
  що помітив, як відтворив, як виправив, як довів, що виправлено. Знайти
  SSRF у своєму коді — сильніший сигнал, ніж стверджувати, що багів немає.
- *Навіщо готувати «чесно про обмеження»?* — Інтерв'юер однаково
  спитає. Знати межі свого рішення і план їх закрити — ознака інженера, а
  не студента, що вивчив відповіді.

**Документація.**
- https://www.themuse.com/advice/star-interview-method

### README переписано для читача, у якого 2 хвилини

**Що і навіщо.** Новий README:
- один абзац-пітч: що це і що в ньому цікавого;
- бейджі: CI, підписаний образ, SBOM;
- таблиця «What this demonstrates»: AppSec, supply chain, Kubernetes,
  observability, risk management. У кожному рядку колонка **Evidence**:
  посилання на тест, документ або verify-скрипт;
- нова Mermaid-діаграма: коміт → gates → build once → Trivy → підпис →
  GHCR → admission (PSA + Kyverno) → pod'и з NetworkPolicy → інтернет
  (внутрішнє заблоковано) і Prometheus/Grafana;
- скріншоти, короткий quickstart (compose, k8s, локально), стисла таблиця
  API, таблиця посилань на всі документи.

Застаріле прибрано: стара таблиця оцінок (github.com A 90), «NetworkPolicy
planned», дублікати розділів, які тепер у `docs/`.

**Питання.**
- *Що рецензент має побачити в README за 30 секунд?* — Що це, чому
  цікаво, і що твердження підкріплені доказами (зелений CI, посилання на
  тести й перевірки). Деталі — тільки за посиланням.
- *Навіщо діаграма архітектури?* — Вона показує межі довіри й порядок
  контролів краще за текст. По ній зручно вести розмову на співбесіді.

**Документація.**
- https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams
- https://mermaid.js.org/syntax/flowchart.html

### Перевірка посилань, Mermaid на GitHub, проєкт завершено

**Що і навіщо.**
- **Посилання.** Скрипт перевірив 12 Markdown-файлів: усі відносні
  посилання і `#якорі` (за правилами слагів GitHub) живі. Бейджі,
  скріншоти й діаграми рендеряться на github.com. Зовнішні посилання на
  документацію здебільшого віддають 200. Десять адрес на сайтах із
  хостингом Netlify (kind, sigstore, kustomize, calico, kyverno) і
  starlette.io з цієї мережі недосяжні (TLS timeout), тому в NEXT.md вони
  чесно позначені як «не перевірено», а не «зламано».
- **Mermaid.** Діаграма в README не рендерилась на GitHub («Unable to
  render rich display»). Винуватець — ребро `-.-x|blocked|`. Замінено на
  `-. "blocked" .->`, як у двох діаграмах у `docs/`, які рендерились.
  Перевірено на сторінці коміту: помилок 0.
- **Проєкт DONE.** NEXT.md тепер — підсумок шести фаз, єдиний дедлайн
  (zlib до 2026-12-10) і список опційних розширень. Уточнення: після
  `exp:` Trivy знову покаже HIGH у вкладці Security, але gate падає лише
  на CRITICAL, тож це треба закрити вручну.

**Питання.**
- *Як перевіряти документацію автоматично?* — Link checker (наприклад,
  lychee) у CI: окремий workflow за розкладом, щоб недоступний чужий сайт
  не блокував реліз.
- *Чому «не вдалося перевірити» ≠ «зламано»?* — Помилка може бути в
  мережі перевіряльника (проксі, TLS, DNS). Звіт має розрізняти «я довів,
  що це не працює» і «я не зміг довести, що працює».

**Документація.**
- https://github.com/lycheeverse/lychee
- https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-diagrams

### Окремий workflow `docs.yml`: перевірка посилань (lychee)

**Що і навіщо.** Посилання в документації «гниють»: сторінки переїжджають,
якорі змінюються. lychee (образ запінений по digest) перевіряє всі `*.md`:
зовнішні URL, відносні файли і `#якорі` (`--include-fragments`).
Запускається при зміні Markdown, щопонеділка і вручну. Це **окремий**
workflow, а не job у CI: недоступний чужий сайт не повинен блокувати
збірку і підпис образу. Внутрішні адреси з SSRF-прикладів
(`http://prometheus`, `169.254.169.254`…) і рядок identity Sigstore
виключені: це не сторінки. Права мінімальні: `contents: read`.

**Питання.**
- *Чому link check не в основному CI?* — Він залежить від чужих серверів.
  Блокувати реліз через те, що впав сайт документації, — хибна тривога, і
  тоді gate почнуть ігнорувати. Окремий workflow сигналізує, не блокуючи.
- *Навіщо `schedule`, якщо є запуск на зміни?* — Посилання ламаються без
  наших змін, коли чужий сайт переїжджає. Розклад це ловить.

**Документація.**
- https://lychee.cli.rs/
- https://docs.github.com/en/actions/writing-workflows/choosing-when-your-workflow-runs/events-that-trigger-workflows#schedule

### Перший запуск lychee знайшов 4 зламані посилання

**Що і навіщо.** З 146 посилань 138 OK, зокрема всі сайти на Netlify, які
з домашньої мережі не відкривались. Отже проблема була в моїй мережі, а не
в посиланнях. 4 справжні помилки, усі в цьому журналі:
- starlette.io переїхав, тепер це `github.com/Kludex/starlette`;
- якір `#cosign-keyless` на kyverno.io я вигадав, його не існує;
- `#ports` на docs.docker.com і `#readme` на GitHub генеруються
  JavaScript'ом, lychee їх не бачить; фрагменти прибрано.

**Питання.**
- *Що показав цей запуск?* — Автоматична перевірка знаходить те, що
  пропускає людина (вигаданий якір), і відрізняє проблему мережі
  перевіряльника від справді мертвого посилання.

**Документація.**
- https://lychee.cli.rs/

### Перевірка 2026-11-22: виправлення zlib ще немає

**Що і навіщо.** Перед дедлайном прийняття ризику (2026-12-10) перевірив, чи
вийшов новий базовий образ. `docker buildx imagetools inspect
python:3.12-slim` повертає той самий digest, що в Dockerfile, а Docker Hub
каже, що тег востаннє оновлювався 2026-11-08, ще до того, як ми прийняли
ризик. Тобто образ не перезбирали і zlib там старий. Нічого не міняю,
лише записую статус і дату в NEXT.md. Ще перевірив: CI і Docs links зелені,
відкритих PR від Dependabot немає, відкритих code-scanning alerts 0.

**Питання.**
- *Як зрозуміти, що новий образ вийшов, не завантажуючи його?* — Порівняти
  digest тегу в реєстрі з тим, що закріплено в Dockerfile. Той самий digest
  означає той самий вміст байт у байт, тож нового сканування не треба.
- *Що буде 2026-12-10, якщо фіксу не буде?* — Trivy знову покаже CVE у
  Security tab. CI не впаде, бо gate спрацьовує тільки на CRITICAL. Тому
  треба свідомо або продовжити прийняття ризику з причиною, або зробити
  `apt-get upgrade zlib1g` у Dockerfile.
- *Чим Dependabot alerts відрізняються від version updates?* — Alerts
  повідомляють про відомі CVE у залежностях. Version updates відкривають
  PR на нові версії. У репозиторії зараз увімкнено тільки version updates.

**Документація.**
- https://docs.docker.com/reference/cli/docker/buildx/imagetools/inspect/
- https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts

## Доступ для secscan-operator (`k8s/components/operator-access`)

**Що.**
- Новий опційний kustomize-компонент `k8s/components/operator-access`:
  одна NetworkPolicy, що впускає на порт 8000 **лише** поди контролера
  secscan-operator (namespace `secscan-operator-system` І мітки поду в
  одному елементі `from` — тобто обидві умови разом).
- Оверлей `k8s/overlays/kind-operator` = `kind` (той самий підписаний
  digest) + цей компонент. Деплой:
  `make k8s-deploy K8S_OVERLAY=k8s/overlays/kind-operator`.
- SSRF-guard, rate limit, egress-політика, PSA, Kyverno — без змін.
  `TRUSTED_PROXIES` не чіпаємо: ліміт рахується за IP поду оператора.

**Навіщо.** Третій проєкт (оператор) викликає `/scan` з кластера. У базі
`default-deny-all` без жодного ingress-правила — це правильно, тож доступ
відкривається окремим, явним і найвужчим правилом, а не послабленням бази.

**Помилка, знайдена живцем.** Перша версія оверлею не мала
`namespace: secscan`. `namespace` з `base` діє лише на ресурси бази, а
NetworkPolicy, додана компонентом на рівні оверлею, потрапила в namespace
`default`, де вона нічого не захищає і нічого не відкриває. `kubectl apply`
писав «created/unchanged», а оператор отримував тайм-аут. Знайшов через
`kubectl get netpol -A`. Виправлення — `namespace: secscan` в оверлеї.

**Питання.**
- *Чому namespaceSelector і podSelector в одному елементі `from`, а не в
  двох?* — В одному елементі це AND (поди з такими мітками в такому
  namespace). У двох окремих — OR: будь-який под у namespace оператора
  АБО под з такими мітками в namespace самого SecScan.
- *Чи не послаблює це SecScan?* — Відкрито лише мережевий доступ для одного
  клієнта. Захисти, що вирішують, *що* сканувати (SSRF-guard) і *як часто*
  (rate limit), ті самі; приватну ціль оператор отримує як відмову.
- *Чому NetworkPolicy потрапила не в той namespace?* — Трансформер
  `namespace` у kustomization застосовується до ресурсів *цього* рівня;
  компоненти й ресурси оверлею його не успадковують від бази.

**Документація.**
- https://kubernetes.io/docs/concepts/services-networking/network-policies/#behavior-of-to-and-from-selectors
- https://kubectl.docs.kubernetes.io/guides/config_management/components/

## README: розділ «Part of a system»

**Що.** У README додано таблицю трьох репозиторіїв (SecScan,
secscan-operator, k8s-attack-defense-lab) з роллю кожного і посиланням на
діаграму системи в README оператора; пояснено, як оператор потрапляє до
API (опційний `k8s/components/operator-access`) і як відмова SSRF-guard
стає умовою `BlockedByPolicy` в операторі.

**Навіщо.** Три проєкти мають читатися як одна система: рецензент, що
відкрив будь-який з них, за один клік бачить два інші і як вони пов'язані.

**Питання.**
- *Як SecScan і оператор ділять відповідальність?* — SecScan вирішує,
  *що* можна сканувати (SSRF-guard) і *як часто* (rate limit); оператор лише
  планує сканування і показує результат у Kubernetes.

## Обслуговування 2026-12-24: виняток zlib закрито

**Що.** Базовий `python:3.12-slim` перезібрано: новий digest має
виправлення не лише для zlib (CVE-2026-85091), а й для HIGH у zstd,
openssl, glibc і passwd. Оновлено digest у Dockerfile, запис із
`.trivyignore` прибрано. Заразом: uvicorn 0.55.0, ruff 0.17.6,
codeql-action 4.39.7, cosign-installer 4.1.4 (PR Dependabot #15, #17, #18,
#20). Python 3.13 (#19) не чіпав: це зміна версії, а не обслуговування.

**Чесно.** Виняток закінчився 2026-12-10, а закрито його лише 2026-12-24.
CI при цьому не впав, бо gate спрацьовує тільки на CRITICAL.

**Питання.**
- *Чи означає чистий Trivy, що CVE в образі немає?* — Ні. Ми скануємо з
  `--ignore-unfixed`: у базі лишаються HIGH, для яких Debian ще не випустив
  виправлення (util-linux, sqlite та інші). Їх закриє наступний образ.
- *Чому не можна покластися лише на Dependabot?* — На перезібраний digest
  тегу `3.12-slim` він PR не відкрив, а запропонував 3.13. Digest тегу варто
  звіряти самому: `docker buildx imagetools inspect python:3.12-slim`.
