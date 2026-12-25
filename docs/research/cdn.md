# CDN с краями в России, СНГ, Китае и Чехии под XHTTP через CDN

Собрано 2026-12-25 по открытым страницам, к v0.39.0. Регистраций, проверок с тестовым аккаунтом и запросов к чужим адресам не было, кроме
чтения опубликованных списков, DNS и RIPEstat. Что нужно ноде — [xhttp-b-v1](../spec/xhttp-b-v1.md); прежнее сравнение —
[xhttp.md](xhttp.md) §6, поправки к нему ниже.

Пометки: **(в)** — вывод; **(п)** — по выдаче поиска, страница не открывалась; **(утв.)** — чужое утверждение, не проверено;
«нет данных» — источник не найден. Номера [N] — источники в конце. Повторно открыты и сверены: запрет у VK [8], пункт оферты
CDNvideo [12], 10 с у Selectel [9], методы [6] и WebSocket [5] у EdgeCenter, оговорка Bunny [33].

## Сводка

**Решение владельца 2026-12-25:** варианты сохраняются все, выбор — ближе к выпуску, по тому, что будет доступно. Условия провайдера —
пометка, а не отказ от варианта. Gcore подходит, Bunny владелец смотрит сам, Selectel — возможно, EdgeCenter — под вопросом.

Ни у одного провайдера, кроме Cloudflare (уже работает), по документации не подтверждены разом все три вещи:
POST, долгий GET без буферизации и достаточный тайм-аут. Это проверяется только тестовым аккаунтом.

**Технически ближе всего** (по настройкам; условия — отдельный вопрос):
1. **Gcore** — POST разрешён по умолчанию (п), тайм-аут чтения 1–120 с, список подсетей открыт без авторизации,
   края в KZ, UZ, AM, AZ, GE, MD (п). Минусы: к источнику только HTTP/1.1; свой порт и буферизация — нет данных.
2. **Bunny** — SSE документированно отдаётся без буферизации, порт источника настраивается (`DnsOriginPort`),
   POST по умолчанию не блокируется (в, есть переключатель `BlockPostRequests`), список краёв открыт (п).
   Края RU, KZ, AM, AZ, GE, MD; в UZ, KG, BY нет. Простой потока около 2 мин; предел тела — нет данных.
3. **Selectel** — POST включается в панели самим, порт/SNI/Host, тайм-ауты настраиваются, есть API списка узлов,
   550 ₽/мес за ресурс с 800 ГБ; края RU, KZ, UZ, KG, BY, AM, GE, MD. Неизвестны верхний предел тайм-аута
   (по умолчанию всего **10 с**), буферизация ответа и тело запроса.
4. **EdgeCenter** — POST по умолчанию, порт `host:порт`, секретный заголовок и API подсетей, края KZ, UZ, KG, BY,
   AM, TJ. Тайм-ауты, буферизация, условия — нет данных (главный сайт и /legal отдают 403 инструменту).

**С оговорками — условия или технические пределы:**
- **VK Cloud CDN** — условиями CDN прямо запрещены прокси, VPN и маскировка трафика [8]; POST только через поддержку.
- **CDNvideo** — оферта п. 4.6 запрещает обход ограничений доступа [12]; заявленные режимы — видео и кеш статики;
  есть сообщения о фильтре по `x_padding` в POST (утв.) [14].
- **Beget** — правила хостинга запрещают VPN и прокси, CDN-раздача — по согласованию (п) [20].
- **Yandex** — POST открывает только поддержка по описанию задачи, источник должен ответить за 5 с [1];
  есть сообщения о буферизации ~32 КБ и 413 на тело (утв.) [15].
- **NGENIX** — только юрлица (п) [23]. **StormWall** (защита сайтов) — от 115 000 ₽/мес на показанных тарифах [25].
- **Fastly** и **CloudFront** — краёв в РФ/СНГ на открытых картах нет [40][41].

**Важно для узла (в):** «пустой кадр раз в 90 с» не проходит при тайм-аутах по умолчанию: Selectel 10 с,
Tencent 15 с, Gcore/Alibaba/CloudFront 30 с. Интервал нужно делать настраиваемым на ресурс (для запаса 5–8 с,
EdgeCenter называет именно это для WebSocket [5]), даже если тайм-аут поднимается в панели.

**Право.** По 149-ФЗ ст. 15.8 владельцы средств доступа к ограниченным ресурсам обязаны этот доступ не допускать,
иначе само средство ограничивается (п) [43]; с 2025-09-01 наказуема реклама средств обхода (п) [44]. Российский CDN —
сторона под этим правом, и у части провайдеров запрет перенесён в договор.

### Поправки к docs/research/xhttp.md §6
- VK: условия есть и это прямой запрет [8] (в таблице «нет данных»). Закрыты и POST, PUT, PATCH, DELETE, OPTIONS [7].
- Gcore: тайм-аут чтения **1–120 с** (выше — по запросу), а не 1–30 с [27]; h2 к источнику нет [28].
- Yandex: порт источника задаётся (п) [3], есть свой SNI [2], **опубликованы подсети CDN** [4], выделенный IP [2].
- Selectel: тайм-ауты (10 с по умолчанию) [9], API узлов [10], точки присутствия и цена [11] — были «нет данных».
- EdgeCenter: POST открыт по умолчанию [6]; «нет данных» по большей части строки закрывается.
- CDNvideo: POST включается самим [13]; есть запрет на обход в оферте [12].
- Bunny: новая редакция AUP (с 2027-01-09) запрещает прокси и анонимайзеры «for malicious or unauthorized
  purposes» в Magic Containers / Edge Scripting [33]; про CDN-зоны такого пункта не видно.

## Чехия

- **Qrator** — тот российский игрок, у которого есть чешская компания: Qrator Labs CZ s.r.o., Прага, сеть AS200449 (десять IPv4 /24) и
  AS209671. AS200449 соседствует с российской сетью Qrator (HLL, AS197068) и с крупными международными операторами.
- Российские сайты стоят не в чешской сети: из 92 крупных по открытому DNS 21 — в российской сети Qrator (AS51115), 14 — за
  Servicepipe (AS201706), 7 — за DDoS-Guard (AS57724), 7 — за NGENIX (AS34879), 4 — за Storm Networks (AS43298); в AS200449 — ни одного.
- Это не CDN, а защита от DDoS с обратным прокси, но для нас это не помеха: нужен вход, который пропускает трафик до ноды.
  Технически по документации подходят два пути, вживую не проверен ни один.
  1. **Прокси TCP** ([описание](https://docs.qrator.net/en/technologies/reverse-proxies/tcp.html),
     [подключение](https://docs.qrator.net/en/connect/reverse-proxies/tcp.html)): режим Raw TCP — для любого источника, Proxy Protocol v1/v2 —
     если источник его понимает; адреса и порты источника задаются. HTTP он не разбирает, поэтому через него прошли бы и REALITY или naive как есть, без
     XHTTP и без TLS на чужой стороне (в). Ноде нужен порт, открытый подсетям прокси без стука, как у `xhttp-cdn`, а подписке — адрес
     прокси вместо адреса ноды: это ближе к relay-v1, чем к CDN (в).
  2. **Прокси HTTP** ([описание](https://docs.qrator.net/en/technologies/reverse-proxies/http.html)) под `xhttp-cdn`: к пользователю по
     умолчанию HTTP/1.1, HTTP/2 включает поддержка; TLS до 1.2; порт источника, SNI и Host настраиваются. Накопление ответа, сроки, размер
     тела — нет данных.
  - Не известно: выдадут ли адрес чешской сети, цена и условия; продажа, судя по сайту, через менеджера (в). Прокси TCP есть и у других
    защит от DDoS — если путь понравится, сравнить их.
- У DDoS-Guard присутствия в Чехии не найдено.
- **CDN77** (Datacamp) — международный CDN с заметной частью адресов в Чехии: до 30 своих заголовков к источнику
  ([API](https://client.cdn77.com/support/api-reference/v3/cdn-resources/add-cdn-resource)); порт источника, POST, сроки и условия — нет данных.

## Техника

| CDN | POST | Порт источника / HTTPS, SNI, Host | Доказать себя источнику; подсети | Поток / тайм-ауты | WS/gRPC |
|---|---|---|---|---|---|
| Yandex | только через поддержку [1] | порт задаётся (п) [3]; HTTP(S), по умолч. HTTP (п); свой SNI [2] | свой заголовок (п) [3]; подсети `tech.cdn.yandex.net/prefixes/yc.json` [4]; mTLS нет данных | 5 с на ответ [1]; буфер ~32 КБ (утв.) [15] | WS через поддержку [1] |
| VK Cloud | только через поддержку [7] | свой порт, HTTP/HTTPS, Host (п) [8a]; SNI нет данных | до 50 своих заголовков [7]; подсети нет данных | нет данных | нет данных |
| Selectel | сам в панели [16] | порт в адресе, HTTPS по умолч., SNI, Host (п) [17] | `GET /nodes/ip2origin` с токеном [10]; заголовки [10]; mTLS в спецификации API нет | 10 с на этап, настраивается, предел нет данных [9]; буферизация нет данных | в API нет WS [10] |
| EdgeCenter | по умолчанию [6] | `host:порт` (п) [18]; SNI нет данных | заголовок (рекомендуют) и API подсетей [19]; «валидация источника» клиентским сертификатом (п) [19a] | тайм-ауты нет данных | WS через поддержку, данные раз в 5–8 с [5] |
| CDNvideo | включается в настройке [13] | `host:443`, HTTPS, проверка серт., SNI, Host [13] | свои заголовки [13]; подсети и mTLS нет данных | тайм-аут задаётся, значения нет данных [13] | нет данных |
| Qrator CDN | нет данных | upstream с портом настраивается в защите Qrator (п); для CDN нет данных [21] | нет данных | нет данных | WS — отдельный тип сервиса (п) [21] |
| DDoS-Guard | нет данных | нет данных | нет данных | нет данных | нет данных |
| NGENIX | методы настраиваются в портале, список нет данных (п) [22] | адрес и протокол источника (п); порт нет данных | есть страница подсетей, не открыта (п) [22] | нет данных | WS упомянут (п) [22] |
| Servicepipe | нет данных | нет данных | нет данных | кеш статики на узлах фильтрации (п) [24] | WS, gRPC, h2 у антибота (п) [24] |
| StormWall | нет данных | backend IP:порт, SNI при HTTPS (п) [26] | нет данных | нет данных | WS на 80/443 [25] |
| Timeweb | нет данных [29] | нет данных (сторонние инструкции расходятся, п) | нет данных | нет данных | нет данных |
| Cloud.ru CDN | нет данных | свой порт, HTTP/HTTPS (п) [30] | нет данных | нет данных | нет данных |
| MTS/MWS | нет данных | HTTP 80 / HTTPS 443 / оба (п) [31] | нет данных | нет данных | нет данных |
| Gcore | по умолчанию (п, старая статья) [32] | HTTP(S) [34]; свой порт нет данных; только HTTP/1.1 [28] | `api.gcore.com/cdn/public-ip-list` без авторизации [35]; заголовки (п) | чтение 1–120 с, соединение 1–5 с [27]; буферизация нет данных | WS есть (из §6) |
| Bunny | переключатель блокировки (п) [36] | `DnsOriginPort`, `DnsOriginScheme` (п) [36] | `bunnycdn.com/api/system/edgeserverlist` (п); секрет через Edge Rules (п) [37] | SSE без буфера, простой ~2 мин, ответ 60 с (из §6) | WS переключатель (из §6) |
| Alibaba CDN | есть; файл через CDN до 300 МБ [38] | порт 1–65535 (п) [39] | нет данных | 30 с HTTP по умолч. [38] | WS только DCDN и только корп. (п) [39a] |
| Tencent EdgeOne | тело до 800 МБ по умолч. (п) [42] | h2 к источнику (п) [42] | mTLS и подсети нет данных | ответ 15 с по умолч., настраивается до 300–600 с; для h2 — 600 с простоя (п) [42] | нет данных |

Порт для пользователя: у всех обычный HTTPS 443; произвольные пользовательские порты ни у кого из российских не
найдены (нет данных). Cloudflare даёт 8443, что у нас и используется. Свой домен с сертификатом (свой или Let's
Encrypt) явно описан у Yandex (п) [3], CDNvideo [13]; у остальных CDN это обычная функция, но не проверялась.

## Доступ и условия

| CDN | Как купить / иностранец | Цена, бесплатно | Правила про прокси/VPN | Белые списки РФ (только заявления) |
|---|---|---|---|---|
| Yandex | онлайн; проверка картой (из §6); идентификация см. ниже | тариф с 2026-07; выделенный IP 5 000 ₽/мес (п) | в AUP пункта нет (из §6); блокировки способов на практике (из §6) | попадание не автоматическое: заявку на `/32` рассматривает Минцифры; для CDN — выделенный IP [45] |
| VK Cloud | онлайн; KZ-витрина есть (п); иностранец нет данных | нет данных | **CDN, п. 3.1 (ред. 2026-08-31): «may not use the Service to organize proxy servers, VPN services and/or traffic masking»** [8]; общие правила запрещают обход ограничений (п) | нет данных |
| Selectel | онлайн в панели; иностранец нет данных | 550 ₽/мес за ресурс, 800 ГБ [11] | текст договора не найден; порты/ресурсы блокируются на границе (п) | сети Selectel в списках — ~2000 IP, не про CDN (утв., п) [46] |
| EdgeCenter | онлайн «тест бесплатно» (п); /legal — 403 | нет данных | нет данных | «Edgecenter, DDoS-Guard, cdn-сегменты» встречаются в списках (утв., п) [47] |
| CDNvideo | физлица и юрлица, **нерезиденты принимаются**, оплата USD/EUR; могут запросить документы плательщика [12] | тест после проверки, 250 ГБ (п); минимум не назван | п. 4.6: нельзя использовать для обхода ограничений доступа, установленных госорганами [12]; VPN по имени не назван | мнение в issue (из §6) |
| Qrator CDN | включается в кабинете клиента Qrator (п) [21]; договор (в) | нет данных | нет данных | нет данных |
| DDoS-Guard | сайт закрыт для инструмента поиска — не читалось | нет данных | нет данных | см. строку EdgeCenter (утв.) |
| NGENIX | **только юрлица**, тест 14 дней, срок 1–12 мес (п) [23] | по запросу | нет данных | нет данных |
| Servicepipe | продажи (в) | защита от ботов от 50 000 ₽, старая статья (п) | нет данных | нет данных |
| StormWall | кабинет и пробный период [25] | от 115 000 ₽/мес (Enterprise ONE); младшие цены не видны [25] | не найдено | нет данных |
| Timeweb | онлайн | нет данных | п. 1.18 правил — ограничение скорости при «нелегитимном» трафике (п); про VPN нет данных | нет данных |
| Beget | онлайн | нет данных | правила: нельзя VPN и прокси; CDN-раздача — по согласованию (п) [20] | нет данных |
| Cloud.ru / MWS | онлайн/контракт (в) | нет данных | нет данных | нет данных |
| Gcore | онлайн (в); иностранец (в) да | нет данных | AUP упомянут в MSA, текст не получен [48] | нет данных |
| Bunny | онлайн; компания в ЕС | pay-as-you-go (цифры не открывались) | см. поправки [33]; «соблюдать применимое право» | нет данных |
| Cloudflare | бесплатный тариф | бесплатно | см. §6 | под белыми списками не работает (из §6) |
| Alibaba | онлайн; проверка личности; без ICP — только вне материка [39b] | нет данных | не читалось | — |
| Tencent EdgeOne | онлайн; для материка — проверка личности и ICP; для физлица-иностранца нет данных [49] | есть личный тариф (п) | не читалось | — |

### Право (коротко)
- РФ: ст. 15.8 149-ФЗ (п) [43]; запрет популяризации обхода с 2024-03-01 и рекламы с 2025-09-01 (п) [44]; с
  2023-12-01 хостинг-провайдеры в реестре и идентифицируют клиентов (406-ФЗ, ПП № 2011; п) [50]. Считается ли CDN
  хостингом — нет данных.
- Беларусь: средства анонимности формально запрещены с 2015 г., ответственности за пользование нет (п) [51].
  Туркменистан: предоставление VPN запрещено (п) [51]. Казахстан, Узбекистан: пользование не запрещено, сайты VPN
  блокируются (п, вторичный источник) [52]. Остальные — не исследовано.

### Китай
Свои узлы на материке есть у многих, но регистрация у провайдера, хоть и международная, не заменяет ICP на домен.
- **Amazon**: ветвь есть — CloudFront China, края в Пекине, Шанхае, Чжунвэе и Шэньчжэне, операторы Sinnet и NWCD. Учётная запись
  отдельная от мировой, имя `*.cloudfront.cn` раздавать нельзя, своему домену нужен ICP
  ([документация](https://docs.amazonaws.cn/en_us/aws/latest/userguide/cloudfront.html)). ICP на корневой домен оформляет лицо на
  материке (п). До записи ICP сервер не вправе отвечать и на 80, 8080, 443 ([ICP у AWS China](https://www.amazonaws.cn/en/support/icp/)).
- **Alibaba**, международная учётная запись: зоны «материк» и «весь мир» требуют ICP, «весь мир без материка» — нет; пользователи
  материка тогда идут на Гонконг, Японию, Сингапур [39b]. ESA умеет вести их на Гонконг по улучшенному пути без ICP, но это дополнение к
  тарифу Enterprise ([документация](https://www.alibabacloud.com/help/en/edge-security-acceleration/esa/use-cases/accelerate-your-website-for-chinese-mainland-users)).
- **Tencent EdgeOne**, международная учётная запись: так же, без ICP — только зона без материка (п) [49].
- Компания вне Китая может оформить ICP через своё отделение на материке (п).
- Cloudflare: China Network — Enterprise и ICP (п) [53]; обычная сеть обслуживает материк извне.
- Итог (в): без китайского лица — края рядом с материком, прежде всего Гонконг. Проверять Alibaba и Tencent без материка: свой порт
  источника у Alibaba есть (п) [39].

## По странам: у кого заявлен край

`+` — заявлен; пусто — на открытой странице не найден (не значит «точно нет»).

| CDN (источник) | RU | KZ | KG | UZ | BY | AM | AZ | GE | MD | TJ | TM |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Cloudflare [54] | + | + | + | | + | + | + | + | + | + | |
| Selectel [11] | + | + | + | + | + | + | | + | + | | |
| Yandex [55] | + | + | + | + | + | | | | | + | |
| EdgeCenter [56] | + | + | + | + | + | + | | | | + | |
| CDNvideo [57], сторонний | + | + | + | + | + | + | + | + | + | + | |
| Cloud.ru (п) [30a] | + | + | + | + | | | + | | + | | |
| VK Cloud (п) [58] | + | + | | | | | | | | | |
| Timeweb [29] | + | + | | | + | | | | | | |
| Gcore (п) [59] | ? | + | | + | | + | + | + | + | | |
| Bunny [60] | + | + | | | | + | + | + | + | | |
| StormWall CDN | + [25] | + (п, «запуск 2026») | | | | | | | | | |
| Akamai (п, трекеры) [61] | | + | | | | + | | | | | |
| Fastly [40], CloudFront [41] | | | | | | | | | | | |

Туркменистан: ни у кого на открытых страницах. Пресс-релиз EdgeCenter 2023 г. называет Туркменистан (п) [62], но на
странице статуса его нет. ASN: NGENIX = «Современные сетевые технологии», AS34879 и AS204878 [63] — это тот «CCT» из
DNS-замера; Servicepipe AS201706 (п); StormWall AS43298 — из задания, самостоятельно не подтверждено; DDoS-Guard
AS57724 (п); Selectel AS49505 (п).

**Местные CDN:** Казахстан — Serverspace CDN (с 2023, п) [64], Kazteleport (обзор, п); CDN Казахтелекома как услуга
не найдена. Узбекистан — Uztelecom называет CDN среди услуг (п) [65], условий нет. Кыргызстан, Беларусь, Армения,
Азербайджан, Грузия, Молдова, Таджикистан, Туркменистан — местных CDN не найдено (искалось поверхностно).

## Что можно узнать только тестовым аккаунтом (или письмом в поддержку)
1. Доходит ли GET-поток без задержки; нужен ли начальный набивочный кусок или 4–32 КБ (Selectel, EdgeCenter, Gcore, Bunny).
2. Максимальный тайм-аут чтения (Selectel, EdgeCenter) и предел общей длительности запроса — ни у кого не найден.
3. Предел и буферизация тела POST (1 МиБ), 60 одновременных POST, лимиты запросов в секунду.
4. Порт источника 8443 и выбор SNI (Gcore, EdgeCenter, Qrator, DDoS-Guard).
5. Фильтры по пути/параметрам/заголовкам (`x_padding` и т. п.), лимиты антиDDoS на частые POST.
6. Проверки личности для иностранного физлица, оплата иностранной картой.
7. Реальное попадание краёв в белые списки операторов — только замером с мобильного в регионе с ограничениями.
8. Тексты условий EdgeCenter, Selectel, DDoS-Guard, Gcore AUP, Qrator — прочитать вручную в браузере.

**Не читалось из-за отказа сайтов:** ddos-guard.net (инструмент поиска отказывает в доступе к домену),
edgecenter.ru/cdn и /legal (403), consultant.ru ст. 15.8 (не ответил).

## Источники (открыты 2026-12-25; дата страницы — где видна)
[1] https://yandex.cloud/ru/docs/cdn/troubleshooting (2026-12-22)
[2] https://yandex.cloud/ru/blog/cloud-cdn-content-delivery-reliability (2026-12-02); https://yandex.cloud/ru/docs/cdn/release-notes
[3] (п) https://yandex.cloud/en/docs/cdn/api-ref/Origin/get ; https://yandex.cloud/en/docs/cdn/operations/resources/configure-basics
[4] https://yandex.cloud/en/docs/overview/concepts/public-ips → https://tech.cdn.yandex.net/prefixes/yc.json
[5] https://edgecenter.ru/knowledge-base/cdn/websockets
[6] https://edgecenter.ru/knowledge-base/cdn/http-methods
[7] https://cloud.vk.ru/docs/en/networks/cdn/instructions/manage-cdn/http-headers
[8] https://cloud.vk.ru/docs/en/start/legal/offer/private-special-conditions/policy-cdn (2026-08-31); общие: https://cloud.vk.ru/docs/ru/start/legal/offer/special-conditions (п)
[8a] (п) https://cloud.vk.ru/docs/en/networks/cdn/instructions/create-resource
[9] https://docs.selectel.ru/en/cdn/source/content-source-timeout/ (2026-12-15)
[10] https://docs.selectel.ru/en/api/cdn/ (спецификация .../cdn.json)
[11] https://docs.selectel.ru/en/cdn/about/about-cdn/ (2026-12-15)
[12] https://www.cdnvideo.ru/oferta/ (ред. 2026-05-28 (п); прочитаны первые ~85%)
[13] https://doc.cdnvideo.com/en/Services_setup/http/
[14] (утв.) https://github.com/XTLS/Xray-core/pull/5414 (2025-12 … 2026-06)
[15] (утв.) https://github.com/Dushnilin/tachyon-ui/issues/2 (2026-12-11)
[16] https://docs.selectel.ru/en/cdn/content/http-methods.md
[17] (п) https://docs.selectel.ru/en/cdn/source/configure-http-source-connection/ ; .../manage-host-header/
[18] (п) https://edgecenter.ru/knowledge-base/cdn/add-origin-and-pull-protocol
[19] https://edgecenter.ru/knowledge-base/cdn/authorize-cdn-servers-if-acl-is-configured-at-source
[19a] (п) https://edgecenter.ru/knowledge-base/cdn/origin-validation-via-ssl
[20] (п) https://beget.com/ru/pravila
[21] https://docs.qrator.net/technologies/cdn.html ; (п) https://docs.qrator.net/connect/cdn.html , .../dashboard/upstreams.html
[22] (п) https://docs.ngenix.net/integraciya-s-platformoi/conf/proksirovanie-keshirovanie-soderzhimogo-veb-resursa ; https://help.ngenix.net
[23] (п) https://www.anti-malware.ru/reviews/NGENIX-public-cloud
[24] (п) https://servicepipe.ru/antibot ; https://www.anti-malware.ru/reviews/Servicepipe-Cybert-4
[25] https://stormwall.pro/products/cdn
[26] (п) https://stormwall.pro/resources/instructions/website-protection/object
[27] https://docs.gcore.com/cdn/cdn-resource-options/general/customize-connection-and-read-timeouts
[28] https://docs.gcore.com/cdn/getting-started/configure-an-origin/configure-http-2-on-the-origin
[29] https://timeweb.cloud/docs/cdn
[30] (п) https://cloud.ru/docs/cdn-edge/ug/topics/guides__common-source.html ; [30a] (п) https://cloud.ru/products/cloud-cdn (условия CDN (V) ссылаются на домен edgecenter.ru, п)
[31] (п) https://mws.ru/docs/cdn/cdn-resoptions.html
[32] (п) https://gcore.com/support/articles/115002226189/
[33] https://bunny.net/acceptable-use/ (действует с 2027-01-09)
[34] https://docs.gcore.com/cdn/cdn-resource-options/general/specify-an-origin-and-the-origin-pull-protocol
[35] https://docs.gcore.com/api-reference/cdn/ip-addresses-list/get-cdn-servers-ip-addresses
[36] (п) https://bunny.net/docs/api-reference/core/pull-zone/update-pull-zone
[37] (п) https://support.bunny.net/hc/en-us/articles/115003578911
[38] https://www.alibabacloud.com/help/en/cdn/product-overview/limits
[39] (п) https://www.alibabacloud.com/help/en/cdn/add-a-domain-name ; [39a] (п) https://www.alibabacloud.com/help/en/doc-detail/145585.htm
[39b] (п) https://www.alibabacloud.com/help/en/cdn/user-guide/change-the-accelerated-region
[40] https://www.fastly.com/network-map/
[41] https://aws.amazon.com/cloudfront/features/
[42] (п) https://edgeone.ai/document/63618 , /46172 , /54759
[43] (п) https://www.consultant.ru/document/cons_doc_LAW_61798/1a807328c80a540bd0bb724927d6e774595431dc/
[44] (п) https://www.vedomosti.ru/press_releases/2025/08/27/v-rossii-vveli-otvetstvennost-za-poisk-ekstremistskih-materialov-i-reklamu-vpn
[45] https://yandex.cloud/en/docs/overview/concepts/info-for-federal-ip-whitelist
[46] (п, утв.) https://habr.com/ru/articles/1027276/
[47] (п, утв.) https://github.com/kort0881/russia-whitelist
[48] https://gcore.com/legal
[49] (п) https://edgeone.ai/document/63620 и разделы EdgeOne о зонах доступности
[50] (п) https://www.consultant.ru/document/cons_doc_LAW_453265/3d0cac60971a511280cbba229d9b6329c07731f7/ ; https://legalacts.ru/doc/postanovlenie-pravitelstva-rf-ot-29112023-n-2011-ob-utverzhdenii/
[51] (п) https://carnegieendowment.org/ru/russia-eurasia/politika/2026/04/belarus-internet-restrictions ; https://www.rtvi.com/news/turkmenistan-internet-shutdown-vpn-blocking-starlink/
[52] (п) https://windscribe.com/censormap/kazakhstan ; https://windscribe.com/censormap/uzbekistan.md
[53] (п) https://chinaready.co/insights/cloudflare-and-china-what-works/
[54] https://www.cloudflarestatus.com/locations
[55] https://yandex.cloud/ru/docs/cdn/concepts/points-of-presence
[56] https://status.edgecenter.ru/
[57] https://www.cdnplanet.com/cdns/cdnvideo/ (дата данных не указана)
[58] (п) https://vkcloud.kz/cdn/
[59] (п) https://gcore.com/network
[60] https://bunny.net/network/
[61] (п) https://www.netify.ai/resources/cdn/akamai/country/kz ; https://www.cdnplanet.com/geo/armenia-cdn/
[62] (п) https://www.vedomosti.ru/press_releases/2023/11/13/edgetsentr-zarabotal-v-kazahstane-i-turkmenii-erid-ldtckr2ar
[63] https://ipinfo.io/AS34879 ; (п) https://whois.ipip.net/AS204878
[64] (п) https://www.comnews.ru/content/229059/2023-09-27/2023-w39/1010/serverspace-zapustil-servis-cdn-kazakhstane
[65] (п) https://uztelecom.uz/en/about-company/general-information/
