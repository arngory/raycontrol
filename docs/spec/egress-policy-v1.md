# egress-policy-v1: BitTorrent и SMTP (порт 25) — одна политика на ноду

Статус: **согласован с владельцем** (2026-11-08), решения — §9. Сервер — raycontrol v0.21.0 (номер предварительный: v0.20.0 занята naive UoT).
niko-server, форк Xray и Niko ради неё не меняются (в том же выпуске v0.21.0 закреплены niko-server v0.14.1 и Xray `88b1d7b` — по другим причинам).

Зачем:
- Сейчас BitTorrent режет только выход Xray, по сниффингу открытого рукопожатия (`internal/render/render.go:1215`).
  Hysteria2 и naive его пропускают. Порт 25 открыт везде ([traffic](../design/traffic.md) §1).
- Спам на порт 25 и торренты — частые причины жалоб хостеру и чёрных списков для адреса ноды.
- Нужен один выключатель на ноду, одинаковый для всех профилей. Как всё новое, он выключен по умолчанию.

Главное решение: **оба запрета — в ядре**, в цепочке output периметра, по UID процессов data plane (9100–9179).
Не в Xray, niko-server и naive по отдельности (почему — §4).

## 1. Политика

```
rayctl egress                          # политика, где действует, счётчики (root)
rayctl egress block bittorrent|smtp|local
rayctl egress allow bittorrent|smtp|local
```

`local` — собственные и локальные сети ноды, с v0.27.0: в отличие от двух других закрыты по умолчанию, §10.

- **Одна на ноду, не на пользователя.** Ядро не знает пользователя: все пользователи профиля идут через один процесс
  и его UID. И жалоба, и чёрный список приходят на адрес ноды.
- Хранится в `settings` базы: ключи `egress_bittorrent`, `egress_smtp`, значение `on`. Нет ключа — выключено.
- Меняет только root, через локальный сокет. Смотреть политику может и группа `raycontrol`, счётчики — только root.
  Удалённого метода нет (решение владельца). Каждая смена — в аудит (`egress.set`).
- Применяет rayspa: rayd кладёт политику в снимок периметра, rayspa переписывает одну цепочку (§3). Data plane не
  перезапускается, соединения не рвутся, действует через 1–2 с.
- **Прежнее правило Xray входит в выключатель.** Из конфигов Xray уходят правило `protocol: bittorrent → block` и
  сниффинг, который нужен только ему (`render.go:1198`, `1440`). Почему:
  - иначе «выключено» значило бы «выключено везде, кроме REALITY и inner»;
  - ядро ловит всё, что ловил Xray, и больше (§2);
  - со сниффингом Xray ждёт первых байт клиента до 200 мс перед dial (`app/dispatcher/default.go:391-419` форка):
    без него быстрее начинаются SMTP 587, IMAP 143, POP3 110, где первым говорит сервер (вывод из кода, замерить).
- **Обновление не ослабляет ноду.** Миграция на v0.21.0 ставит `egress_bittorrent=on` там, где уже были сервисы
  Xray (`inner`, `reality`): торренты там резались и раньше, теперь режутся и на Hysteria2 и naive. Новая установка —
  оба выключены. Об этом строка в заметках к релизу и в `rayctl status`.
- Нода `rayd serve -supervise`: data plane идёт под UID rayd. Переход в `egress` там ловит и UID rayd (решение
  владельца): свой трафик rayd (DoH ноды, пробы, ACME, Cloudflare, проверка обновлений) на 25 и с подписями
  BitTorrent не ходит, ложных срабатываний нет. Защита `to_node` на таких нодах по-прежнему не действует: rayd сам
  ходит к адресам ноды.

## 2. Где и что ловится

Трафик пользователей уходит в интернет только из процессов с UID 9100–9179: фронт 9100 (`render.go:40`), сервисы
9110–9179 (`internal/store/ports.go:57`). Yggdrasil и DNS-туннели выходят через `inner` (`render/yggdrasil.go:151`,
niko-server `nikoserver/backend.go:43`, slipstream `--target-unix`, `render.go:998`), то есть через тот же Xray.
rayd (9190: пробы, до v0.38.0 и DoH ноды) в диапазон не входит: трафик пользователей он не несёт.

| Профиль | Процесс | SMTP 25 | BitTorrent | BT по UDP: что дальше |
|---|---|---|---|---|
| REALITY | Xray `reality` | ядро | ядро | Xray получает EPERM и, по коду, закрывает UDP-сессию целиком (`proxy/freedom/freedom.go:645-648` форка) |
| inner: Yggdrasil, dnstt, masterdns, slipstream | Xray `inner` | ядро | ядро | так же |
| Hysteria2 (masq, obfs) | niko-server | ядро | ядро | ошибку отправки не смотрит: теряется одна датаграмма (`nikoserver/hysteria.go:304`) |
| naive (HTTP/2, HTTP/3, UoT) | `rayd naive`, свой UID (`internal/deploy/deploy.go:415-445`) | ядро | ядро | UoT: так же, поток живёт (`internal/naive/uot.go`, `send`: поток закрывает только `net.ErrClosed`) |
| relay | — | на выходе | на выходе | relay шлёт только к выходу через DNAT (`internal/perimeter/firewall.go:128-147`), правило не нужно |

Ловится одинаково на всех профилях, в каждом пакете:
- **SMTP:** TCP на порт 25, IPv4 и IPv6.
- **BitTorrent по TCP:** сегмент начинается с `\x13BitTorrent protocol` (открытое рукопожатие BEP 3).
- **uTP:** ST_SYN (BEP 29): первый байт 0x41, `timestamp_difference` 0, полезная нагрузка 20 байт (libtorrent) или
  30 (с битами расширений, как у µTorrent и в тесте форка Xray). Заголовок uTP открыт: SYN ловится и с MSE внутри.
- **UDP-трекер:** connect BEP 15 — 0x41727101980, action 0.
- **DHT:** запрос BEP 5 начинается с `d1:ad2:id20:` (bencode требует порядка ключей; так пишут libtorrent и
  jech/dht — вывод).

Не ловится нигде, и обещать этого нельзя:
- **зашифрованный BitTorrent по TCP (MSE/PE)**: после TCP-рукопожатия — случайные байты. qBittorrent и Transmission
  шифрование по умолчанию допускают, а libtorrent при `pe_enabled`, похоже, сначала пробует его (вывод по
  документации, не проверено). Значит, обмен с пирами по TCP в основном проходит;
- трекеры по HTTPS и HTTP (строка запроса не на постоянном месте), PEX внутри потоков, WebTorrent (WebRTC);
- BitTorrent внутри другого туннеля через профиль (WireGuard поверх Hysteria2).

Итог: нет DHT и UDP-трекеров, uTP не устанавливается, открытое рукопожатие сбрасывается. Магнет-ссылки без
HTTPS-трекеров почти не находят пиров; торрент с HTTPS-трекером идёт по TCP с шифрованием. Это помеха и меньше
поводов для жалоб, а не запрет.

## 3. Правила ядра

В таблице `raycontrol` (`internal/perimeter/firewall.go:251`), после правил `to_node`:

```
chain output {
	...                                         # to_node, как сейчас (firewall.go:253-255)
	meta skuid 9100-9179 jump egress            # GuardUIDs
	meta skuid @egress_uid jump egress          # UID rayd на supervised-ноде; иначе набор пуст
}
chain egress {                                  # rayspa пишет целиком: flush + правила политики
	tcp dport 25 counter reject with tcp reset comment "smtp"
	meta l4proto tcp @ih,0,8 0x13 @ih,8,128 0x426974546f7272656e742070726f746f @ih,136,24 0x636f6c counter reject with tcp reset comment "bittorrent-tcp"
	meta l4proto udp @th,64,8 vmap { 0x00 : jump bt_tracker, 0x41 : jump bt_utp, 0x64 : jump bt_dht }
}
chain bt_tracker { @th,64,64 0x41727101980 @th,128,32 0 counter drop comment "bittorrent-tracker"; }
chain bt_utp {                                  # и байт расширения, как в проверке форка Xray
	udp length 28 @th,72,8 0 @th,128,32 0 counter drop comment "bittorrent-utp"
	udp length 38 @th,72,8 2 @th,128,32 0 @th,224,16 8 counter drop comment "bittorrent-utp"
}
chain bt_dht { @th,64,96 0x64313a6164323a696432303a counter drop comment "bittorrent-dht"; }
```

Реализация (v0.21.0): набор `egress_uid`, цепочки и правила rayspa меняет одной транзакцией nft; если ядро её не
берёт, прежняя политика остаётся, а таблица и снимок применяются без неё. С R4-38 транзакций две: сначала
`egress_local` (§10), потом всё остальное (`egress_uid`, SMTP, BitTorrent); отказ одной не снимает и не держит
другую — ядро, которое не берёт ни `@ih`, ни `tcp doff`, всё равно закрывает локальные сети, и наоборот. Ошибка
называет, какая часть не встала, и обе пробуются снова. Без проверки байта расширения
(`udp length { 28, 38 }` и только `timestamp_difference`) правило ловило бы 20-байтный DNS без EDNS с любым ID
`0x41xx`, то есть 1/256 таких запросов, а не 1/65 536.

- **Без `ct state new`.** Первое же сравнение (`tcp dport 25`) отпускает все прочие пакеты, conntrack не нужен.
  `ct state new` лишь оставил бы жить соединения на 25, открытые до включения, а «включено» значит «сразу».
- **Цена.** На пакет data plane — сравнение UID, переход и 2–3 сравнения. Замер (Linux 6.18, nft 1.0.9, loopback,
  UDP 1200 байт под UID 9100): sendto ~1,9 мкс, с цепочкой +0,05–0,3 мкс, на уровне шума замера. Пакеты к клиентам
  (QUIC, REALITY) тоже идут через цепочку, но они зашифрованы и не совпадают.
- **IPv4 и IPv6.** Таблица `inet`, в правилах нет `ip`/`ip6`: одно правило на оба семейства.
- **`@th` и `@ih`.** UDP — смещения от `@th` (заголовок всегда 8 байт), это работает на любом ядре. TCP — от `@ih`:
  заголовок TCP переменной длины. На 6.18/1.0.9 `@ih` работает; Debian 12 и Rocky 9 (ядро 5.14) — проверить в
  CI `install`. Где нет — два правила по `tcp doff 5` и `tcp doff 8` со смещениями от `@th`.
- **TCP — reset, не drop.** При drop процесс ждёт ответа на SYN до своего тайм-аута dial: у naive и Hysteria2 это 10 с
  (`internal/naive/naive.go:108`, `nikoserver/hysteria.go:205`), и приложение всё это время висит. С reset процесс
  сразу получает ECONNREFUSED (25) или ECONNRESET (рукопожатие BT). Клиент видит ошибку, как для любого
  недоступного назначения: naive сбрасывает поток ([naive-uot-v1](naive-uot-v1.md) §4), Hysteria2 закрывает поток
  (`nikoserver/hysteria.go:213-221`), Xray закрывает подпоток VLESS. Точный вид ошибки в приложении зависит от
  TUN-стека Niko (вывод). Пир при сбросе рукопожатия получает TCP-соединение без данных.
- **UDP — drop:** через прокси сбрасывать нечего. Процесс получает EPERM на sendto (что дальше — таблица §2).
- **Ложные срабатывания:**
  - порт 25 конечным пользователям почти не нужен: это обмен между почтовыми серверами. Клиенты отправляют почту
    через 587 (STARTTLS) и 465 (TLS, RFC 8314). Многие хостеры и так закрывают 25 наружу;
  - **465 и 587 открыты.** Там отправка со входом в свой ящик, и спам с них — дело почтового провайдера и его
    лимитов. Закрыть их — сломать почту в телефоне и в Thunderbird;
  - рукопожатие BT, трекер и DHT — 12–20 постоянных байт в начале: в зашифрованном потоке это 2⁻⁹⁶ и меньше;
  - uTP SYN — слабое место: DNS-запрос ровно в 20 байт, без EDNS, с ID 0x4100 (имя из двух букв, `co.`)
    совпадает (проверено). Это 1/65 536 таких запросов, обычные длиннее и с EDNS. WireGuard handshake initiation
    (первый байт 0x01), QUIC Initial, DNS с EDNS и uTP ST_DATA не совпадают (проверено).

## 4. Почему не в процессах

- **Xray** ловит открытое рукопожатие и uTP SYN (`app/dispatcher/sniffer.go:41,43` форка), трекеры и DHT — нет. По
  UDP смотрит только первый пакет сессии: один `Dispatch` на сессию (`common/mux/server.go:232`). Теста на
  правило сейчас нет.
- **niko-server** (Hysteria2) не сниффит: соединяется сам, мимо роутера sing-box (`nikoserver/hysteria.go:204-307`).
  Понадобились бы проверка первых 20 байт потока, проверка каждой датаграммы, счётчики через `stats_socket` и
  параметр `options.block_bittorrent`. Конфиг читается с `DisallowUnknownFields` (`nikoserver/config.go:299-301`),
  поэтому raycontrol сначала закрепляет новый релиз (v0.15.0) в `deploy/versions.env`, и только потом render пишет
  поле в `backend.json` (`render.go:1555-1566`). `sniff.UTP` из sing-box (`common/sniff/bittorrent.go:56`) брать
  нельзя: он принимает любой тип пакета uTP, и WireGuard handshake initiation (148 байт, `01 00 00 00 …`) проходит
  у него как uTP (проверено). Это отрезало бы WARP, который [traffic](../design/traffic.md) §2 советует вести через
  Hysteria2. Строгая проверка ST_SYN форка Xray (`common/protocol/bittorrent/bittorrent.go:34`) так не ошибается.
- **naive.** В `go.mod` нет ни sing, ни sing-box, а пакет `sniff` тянет `adapter` и `constant`, то есть весь
  sing-box в rayd. Нужен свой разбор, строк 60. CONNECT: первые 20 байт выгрузки на лету, уже после dial (ждать
  байт клиента нельзя: при протоколах, где первым говорит сервер, клиент молчит). UoT: каждый пакет в `send`
  (`internal/naive/uot.go`).
- **SMTP** в процессах проще (в Xray — одно правило `port: 25`), но мест всё равно три.

Итого: три реализации в двух репозиториях и релиз niko-server, а Xray всё равно смотрит только первый пакет сессии.
Ядро — одно место, каждый пакет, и новый процесс data plane попадает под правило по UID сам. Плата: `@ih` нужна от
ядра, политики «на пользователя» нет, на supervised-нодах правило ловит весь UID rayd.

## 5. Изменения по компонентам

raycontrol:
- store: два ключа `settings` и миграция из §1. API `node/v1`: `GetEgress`, `SetEgress {bittorrent, smtp}`
  (локальный сокет), аудит `egress.set`. rayctl: `rayctl egress`; счётчики показывает только root, как ранние
  отбросы в `rayctl metrics` (`cmd/rayctl/backup.go:204`).
- `perimeter.proto`: `Snapshot.egress = 12`, `message Egress { bool smtp = 1; bool bittorrent = 2; }`; rayd
  заполняет его в `internal/api/perimeter.go:79`.
- perimeter: в `Ruleset` — переход в `egress` и пустые цепочки; `Firewall.SetEgress(smtp, bittorrent)` — `flush
  chain` и правила одной транзакцией nft. Gate применяет политику по снимку и после восстановления таблицы
  (`internal/perimeter/gate.go:268`, `:570`). На relay не применяется: data plane там нет.
- hostcheck (`rayctl check`) и `rayctl egress block` прогоняют цепочку через `nft -c`, как сейчас `Ruleset`
  (`internal/hostcheck/hostcheck.go:213`). Ядро её не берёт — отказ с причиной.
- render: у Xray нет `sniffing` и правила `bittorrent` (`render.go:1199`, `1203`, `1215`, `1440`). Конфиг Xray от
  политики больше не зависит: Xray перезапускается один раз, при обновлении.
- [traffic](../design/traffic.md) §1: вместо «BitTorrent режет только Xray» — ссылка сюда.

naive, niko-server и форк Xray — без изменений, у Xray меняется только конфиг. Niko — ничего: поля о политике в
подписке нет (§9), владелец может сказать о ней в описании ноды.

## 6. Счётчики и журналы

- Только счётчики правил nft, по `comment`: `raycontrol_egress_blocked_packets_total{rule="smtp|bittorrent-tcp|
  bittorrent-utp|bittorrent-tracker|bittorrent-dht"}` и `…_bytes_total`. Для TCP пакет ≈ попытка, для UDP —
  датаграмма.
- Ни адресов, ни портов назначения, ни пользователей. В правилах нет `log`, и в окне отладки тоже: строка журнала
  несла бы адрес назначения (P3, [observability](../design/observability.md) §2).

## 7. Тесты

- **perimeter** (CI `perimeter`, настоящий nft в network namespace): `TestNetnsEgress` рядом с
  `TestNetnsDataPlaneToNode` (`internal/perimeter/netns_test.go:741`), сокеты под UID через `dialAs` и `sendUDPAs`
  (`:857`, `:839`):
  - политика выключена — проходит всё;
  - `smtp`: 25 по IPv4 и IPv6 — ECONNREFUSED; 465 и 587 проходят; UID 0 проходит;
  - `bittorrent`: рукопожатие — ECONNRESET, пир данных не получает; трекер, uTP SYN (20 и 30 байт), DHT — EPERM, не
    доставлены; WireGuard initiation, QUIC Initial, DNS с EDNS, uTP ST_DATA, HTTP — доставлены;
  - счётчики растут; после `flush ruleset` цепочка возвращается из снимка.

  Эти векторы уже прогнаны вручную (Linux 6.18, nft 1.0.9, netns, UID 9100 и 9150): всё как в списке; IPv6 там не
  было.
- **xray** (CI `xray`, под `unshare -n` от root): `inner` из render (уже без сниффинга), pinned niko-server
  (Hysteria2) и `rayd naive` (CONNECT и UoT) идут под UID из 9110–9179. Назначение — адрес из 198.51.100.0/24 на
  dummy-интерфейсе, этой сети нет в `privateNets` (`render.go:1159`). На каждый профиль: 25 отказывает быстрее 1 с;
  рукопожатие BT сброшено, HTTP идёт; после uTP SYN у Xray UDP-сессия закрыта, у Hysteria2 и naive следующая
  датаграмма доходит.
- **render** (модульный): у Xray нет `sniffing` и правила `bittorrent`; снимок несёт политику. Тесты пробы через
  туннель (`ThroughXray`) должны пройти без сниффинга: имя пробы приходит назначением, а не из SNI (вывод).
- **install** (CI `install`: Debian 12/13, Ubuntu 24.04, Rocky 9/10): `rayctl egress block bittorrent` и `smtp`
  загружаются. Это же проверка `@ih` на каждом ядре.

## 8. Версии

- raycontrol v0.21.0 (номер предварительный): `rayctl egress`, цепочка `egress`, `Snapshot.egress`, Xray без
  сниффинга и правила BitTorrent, миграция `egress_bittorrent=on` для нод с Xray, метрики §6.
- niko-server, Xray, Niko — ради политики без изменений.
- Нода до v0.21.0: `rayctl egress` нет, BitTorrent режет только Xray, как в [traffic](../design/traffic.md).

## 9. Решения владельца

1. **Миграция:** BitTorrent остаётся закрытым при обновлении там, где были сервисы Xray (§1). Новая установка — всё
   выключено.
2. **Удалённого метода нет:** политику меняет только root на ноде.
3. **Поля `egress` в подписке нет.** Вместо него владелец ноды пишет своё описание
   (`rayctl node note`, [subscription-v1](subscription-v1.md) §3) и может сказать там о политике сам.
4. **Supervised-ноды** охвачены через UID rayd (§1).
5. **Порты:** в v1 только 25.

## 10. Локальные сети ноды (`local`, v0.27.0, R4-38)

Зачем: пользователь прокси может попросить ноду соединиться с 127.0.0.1, с её собственными адресами, с частными
сетями, link-local и адресом метаданных облака (169.254.169.254, `fd00:ec2::254`). Так он достаёт локальные службы
`rayd`, API метаданных провайдера (там бывают ключи и токены машины) и соседей ноды в частной сети VPS.

Что закрывало это до v0.27.0, по слоям:

| Слой | Что закрыто | Где |
|---|---|---|
| naive | всё, кроме публичного unicast, и собственные адреса ноды; отказ — `502 niko-ack: denied` | `internal/naive/naive.go` `Public`, `dial.go` |
| Xray (inner, REALITY) | `privateNets`: тот же список, что в периметре ниже | `internal/render/render.go`, правило routing → `block` |
| niko-server (Hysteria2, Yggdrasil) | своя проверка назначения (`NIKO_SERVER_UNSAFE_ANY_DESTINATION` снимает её в тестах) | niko-server |
| systemd | `IPAddressDeny=localhost link-local multicast 10/8 172.16/12 192.168/16 100.64/10 fc00::/7` у naive, Hysteria2 и Yggdrasil с публичными пирами; разрешены 127.0.0.53/54 (заглушка) и 127.0.0.1 (проба). У Xray — нет | `internal/deploy/deploy.go` `denyLocal` |
| периметр, `to_node` | собственные адреса ноды, кроме loopback (заход к своему 443 тоже), широковещательный адрес подсети, порты заглушки кроме 53 | `internal/perimeter/firewall.go`, цепочка `output` |

Дыры: Xray и rayd под `-supervise` — без `IPAddressDeny`; `IPAddressDeny` нужен cgroup BPF, и в контейнере
(LXC) он может не действовать; loopback, частные сети и метаданные в ядре не закрывал никто. Ошибка в одном процессе
открывала их.

Стало: в политике есть третья часть, `local`, **закрытая по умолчанию** (единственная такая: открыть их значило бы
ослабить ноду, а не включить новый запрет). В таблице периметра:

```
set local4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 168.63.129.16/32,
	169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 }; }
set local6 { type ipv6_addr; flags interval; elements = { ::/96, fc00::/7, fe80::/10, ff00::/8, 64:ff9b::/96,
	64:ff9b:1::/48, 2002::/16 }; }
chain output {
	...                                             # to_node, как прежде
	meta skuid 9100-9179 ct state new,untracked jump egress_local
	meta skuid 9100-9179 jump egress
	meta skuid @egress_uid jump egress
}
chain egress_local {                                # rayspa пишет целиком вместе с egress (§3)
	meta l4proto { tcp, udp } ip daddr { 127.0.0.53, 127.0.0.54, 168.63.129.16 } th dport 53 return
	ip daddr 127.0.0.1 meta l4proto . th dport { tcp . 8443, udp . 8443 } return   # порт подписки: проба
	ip daddr @local4 meta l4proto tcp counter reject with tcp reset comment "local"
	ip daddr @local4 counter reject with icmpx admin-prohibited comment "local"
	ip6 daddr @local6 meta l4proto tcp counter reject with tcp reset comment "local"
	ip6 daddr @local6 counter reject with icmpx admin-prohibited comment "local"
}
```

- **Список** — тот же, что `privateNets` у Xray (тест сверяет оба), с IPv6-префиксами, которые несут IPv4: NAT64
  `64:ff9b::a9fe:a9fe` — это 169.254.169.254. naive получил недостающие 0/8, 192.0.0.0/24, 198.18/15, 240/4.
  Адреса платформ облаков — внутри этих диапазонов (AWS 169.254.169.254, 169.254.169.253, `fd00:ec2::254`,
  `fd00:ec2::253`; GCP `fd20:ce::254`; Alibaba 100.100.100.200 — CGNAT; OpenStack `fe80::a9fe:a9fe`), кроме
  WireServer Azure 168.63.129.16: публичный адрес, который отвечает только внутри Azure (DHCP, DNS, пробы
  балансировщика, канал агента к хосту), — он в списке отдельно, `/32`, и в проверке naive тоже.
  Yggdrasil (`200::/7`) в списке нет: локальная сеть пользователя ([lan-v1](lan-v1.md)) идёт внутри ядра Yggdrasil в
  niko-server и через unix-сокет в `inner`, мимо сокетов ядра, и не меняется. DNS-туннели и Yggdrasil тоже ходят в
  `inner` через unix-сокеты.
- **Только новые потоки.** `ct state new` проверяется до набора: пакет установленного соединения платит одно
  сравнение UID и одно сравнение состояния, без поиска в наборе. Ответы клиентам, пришедшим с частных адресов (relay
  в той же частной сети, тест в LAN), — не новые потоки и проходят. Соединения, открытые до включения, живут до конца.
  **И неотслеживаемые** (`ct state new,untracked` — маска, то же одно сравнение): ответы DNS-туннелей фронта (UID
  9100 с портом DNS-туннеля) идут мимо conntrack (`notrack_out`, [conn-limit-v1](conn-limit-v1.md) §6.2), а
  неотслеживаемый пакет никогда не `new` — с одним `ct state new` фронт со своего порта 53 слал бы в любую
  локальную сеть (SNMP в LAN, 169.254.169.254). Цена: запрос к DNS-туннелю с локального адреса (резолвер или
  клиент в частной сети ноды) остаётся без ответа, пока `local` закрыт; запросы с публичных резолверов не
  затронуты. Заглушка на `lo` не затронута: `notrack_out` только для `oif != "lo"`.
- **Только UID 9100–9179.** UID rayd на supervised-ноде (`egress_uid`) сюда не попадает, как и в `to_node`: rayd
  сам ходит к локальным адресам (DNS, проба). Там остаются только проверки процессов, и
  `rayctl status` на такой ноде так и пишет (`egress set: …; local networks: not in the kernel here …`), а не
  «blocked»: периметра у `-supervise` по умолчанию нет вовсе, SMTP и BitTorrent держит только запущенный вручную
  `rayspa`.
- **Исключения:** резолверы на 53, TCP и UDP (`perimeter.LocalResolvers`; niko-server — Hysteria2 и Yggdrasil с
  публичными пирами — разрешает имена системным резолвером): заглушка systemd-resolved 127.0.0.53 и 127.0.0.54
  (остальные её порты по-прежнему закрывает `to_node`) и резолвер платформы Azure на WireServer, 168.63.129.16:
  на ВМ Azure без systemd-resolved (RHEL, Rocky с NetworkManager) `/etc/resolv.conf` называет его самого, и без
  исключения data plane терял бы каждое имя. Остальные порты WireServer (80, 32526 — канал агента к хосту) закрыты.
  И порт подписки на 127.0.0.1, TCP и UDP: туда ведёт имя пробы канала ([probe-v1](probe-v1.md)); порт приходит в
  снимке (`Egress.local.loopback`). Другой резолвер из локальных сетей в `/etc/resolv.conf` (частный резолвер
  провайдера, 169.254.169.253 AWS, 198.18.0.0/15) data plane не достаёт: `deploy.SandboxResolverProblem` (`rayctl
  check`, предупреждения установки и `rayctl apply`) считает достижимым ровно то, что пропускают и `IPAddressDeny`
  юнитов, и эта цепочка, — из тех же списков (`unitDenied`, `LocalNets`, `LocalResolvers`), — и предупреждает об
  остальном. Тест `TestNetnsLocalAzure`: UDP и TCP UID 9150 на 168.63.129.16:53 проходят, TCP на :80 и :32526 —
  сброс сразу, UDP туда — EPERM.
- **Цель REALITY на локальном адресе** (решение владельца: такие цели должны работать). Оператор может красть у
  своего же веб-сервера (`{"target":"127.0.0.1:8443",…}`) или у сервера в частной сети. Цель набирает сам Xray
  сервиса REALITY, от UID этого сервиса и мимо своей маршрутизации, и `egress_local` её сбрасывал бы: REALITY
  умер бы для всех клиентов и проб, а видно это было бы только по счётчику `local`. Поэтому `rayd` кладёт в снимок
  (`Egress.local.exempt`: адрес, протокол, порт, UID) цель каждого включённого сервиса REALITY, если она задана
  **адресом** из локальных сетей, и `rayspa` пропускает ровно её: `meta skuid <UID сервиса> ip daddr 127.0.0.1
  meta l4proto tcp th dport 8443 return`, до отказов. `rayctl egress` перечисляет такие исключения (`local
  exempt`). **Что это открывает и кому:** этот адрес и порт, только процессу этого сервиса REALITY. Через него —
  каждому, кто подключится к порту сервиса без его ключей (пробы, сканеры): REALITY отдаёт им цель, так он и
  устроен, и этого оператор и хотел. Пользователям туннеля — нет: трафик пользователей REALITY уходит из того же
  процесса, но маршрутизация Xray закрывает `privateNets` (`internal/render/render.go:1286`, тот же список, что
  здесь), а `freedom` форка без своего правила частные адреса не набирает (`render.go:1292`); naive (`internal/naive/naive.go:320`,
  `Public`) и Hysteria2 (niko-server со своей проверкой и `IPAddressDeny`, `internal/deploy/deploy.go:488`) идут
  от своих UID, исключение их не касается. Цель-**имя**, которое разрешается в локальный адрес, исключения не
  получает: решало бы DNS (обычно чужого) имени, что открыть процессу, через который ходит весь интернет, —
  169.254.169.254 тоже; проверка цели (`rayctl status`, `reality-target`) такую цель называет ошибкой и
  предлагает задать адрес. Кроме имени **`localhost`** (в любом регистре; RFC 6761 §6.3: это loopback, что бы ни
  сказал DNS, `/etc/hosts` даёт 127.0.0.1 и ::1): цель `localhost:8443` — естественная для своего nginx и
  встречается у нод, созданных до v0.27.0, — даёт два исключения, 127.0.0.1 и [::1] с её портом, для UID сервиса:
  резолвер Xray может взять любой из адресов.

  Цель на **собственном адресе ноды**, кроме 127.0.0.0/8 и ::1, и цель `0.0.0.0` или `::` исключения не дают:
  первую `to_node` сбрасывает раньше `egress_local`, вторую ядро набирает как loopback, и правило с адресом
  `0.0.0.0` не совпадает никогда. Создание сервиса и `rayctl service set` такие цели не принимают
  (`provision.CheckTargetAddr`: «use 127.0.0.1:PORT»), проверка цели отвергает и имя, которое разрешается в
  собственный адрес. Проверка цели идёт от `rayd`, а не от процесса сервиса: `rayd` под `local` не попадает,
  поэтому путь data plane она не проходит; его обеспечивает исключение из тех же настроек.

  **Цель меняется на месте:** `rayctl service set NAME target=HOST:PORT` (v0.27.0). Проверяется, как при создании:
  `RealityTarget` с `sni` сервиса, `CheckTargetAddr`, и API проверяет сам сайт с ноды (`CheckRealityTarget`: TLS
  1.3, X25519MLKEM768, HTTP/2, длина цепочки, имя не в локальную сеть). Отказ ничего не меняет и в аудит не идёт,
  как и при создании; принятая — аудит `service.set target=…`, `rayd` перерисовывает Xray сервиса и перезапускает
  его. Ключи, shortIds и `sni` (из которого `serverNames`) не меняются — секреты сервиса не трогаются, — поэтому
  ссылки клиентов прежние. Не для самокражи (`site`): её имя — имя сайта ноды, сертификата на него у чужой цели нет.

  **Цели, заданные раньше**, о которых data plane не знает: `rayctl check` (пункт `reality target NAME`, уровень
  Advised) и первый шаг `rayctl update` (строки `warning:`, и с `-check`) называют каждый включённый сервис REALITY,
  чья цель — имя (кроме `localhost`), разрешающееся в локальный адрес, пока `local` закрыт (при обновлении с `rayd`
  до v0.27.0 — закрыт: обновление его закроет), или собственный адрес ноды (адресом или именем), или `0.0.0.0`, — с
  командой исправления: `rayctl service set NAME target=ADDR:PORT` (для имени в локальную сеть — его адрес, `sni`
  остаётся) или `rayctl egress allow local`. `rayctl status` показывает то же в цикле `reality-target NAME` у
  `rayd` (`provision.ForService` добавляет команды к отказу проверки цели). Только на ноде: имена — как их
  разрешает её резолвер, адреса — её собственные; на `-supervise` — нет (data plane там от UID `rayd`).

  Других целей, которые оператор задаёт адресом и которые набирает data plane, нет: самокража (`site`) и цель-сокет
  идут через unix-сокет; hy2-masq маскируется сайтом ноды (тоже сокет); пиры Yggdrasil — публичные по смыслу,
  частные адреса и loopback `YggdrasilPeers` не принимает (`internal/provision/provision.go:1047`), а адрес из
  CGNAT, 198.18/15 или имя, которое разрешается в локальный адрес, `local` сбросит; DoH и вышестоящие резолверы
  ходят от `rayd`.
- **Отказ быстрый и без ожидания:** TCP получает сброс (ECONNREFUSED) сразу, как в `to_node` и в правиле `smtp`;
  UDP и ICMP — EPERM на sendto. Ошибка ICMP на connect тут не годится: она приходит, пока connect держит сокет,
  ядро считает её мягкой, и отказ ждёт первой повторной отправки SYN — секунду (проверено тестом в netns). Drop
  держал бы connect до тайм-аута. Первая линия — проверки процессов:
  naive отвечает `502 niko-ack: denied` ещё до пакета; ядро — страховка на случай, если процесс ошибся.
- **Счётчик** `raycontrol_egress_blocked_packets_total{rule="local"}`, без адресов, как §6.

Выключатель — `rayctl egress allow local` (root, на ноде, аудит `egress.set: allow local`): ключ `egress_local =
allow` в `settings`; `block local` удаляет ключ. Он снимает только правило периметра. Проверки процессов (naive,
Xray, niko-server, `IPAddressDeny`) остаются: выключателя у них нет, и через прокси локальные сети всё равно не
открываются. Выключатель нужен на случай, когда ядро или правило мешают сами (например, ядро не берёт правило).

Совместимость: в снимке `Egress.local` есть всегда (новый `rayd`); снимок без него (старый `rayd`) rayspa читает
как «не закрывать», как было. Старый `rayctl` с новым `rayd` не видит части `local`, а новый со старым показывает
её открытой — так и есть.

Тесты: модульные — правила (`TestEgressScript`, `TestRulesetLocal`), список у Xray и naive
(`TestPrivateNetsArePerimeters`, `TestPublicNotLocal`), предупреждение о резолвере (`TestSandboxResolverProblem`,
`TestSandboxReachesAgrees`), цели REALITY (`TestRealityLocalTarget`, `TestCheckRealityTargetReach`,
`TestRealityTargetWarning`, `TestRealityTargetOption`, `TestSetRealityTarget`, `TestRealityTargetWarnings`),
хранилище, API, `rayctl egress`; в CI `perimeter` — `TestNetnsLocal` (loopback как локальная сеть: отказы,
исключения, цель `localhost`, ответы клиенту, выключатель) и `TestNetnsLocalAzure` (резолвер Azure на 53 — да,
другие его порты и 169.254.169.253:53 — нет).
