# BBRv3 на стороне сервера: ядро ноды, quic-go, Hysteria2, slipstream

Статус: разбор на 2026-12-05 для решения владельца «перевести весь стек на BBRv3». Сторона сервера; клиент (sing-quic
клиента, QUIC Chromium в cronet, Android, ядро роутера OpenWrt) — в документе клиентской сессии того же вида. Документ код
не меняет. Версии: raycontrol `a5c7b1c`, форк quic-go `raycontrol/v0.66.0` на `2e4e311`, niko-server v0.19.4
(`69b5f6d`), picoquic `b767878` (подмодуль slipstream `63a91c0`, после server-v0.3.0).

Откуда факты: **код** — файл и строка в названной версии; **CZ** — `uname -r`, `modinfo tcp_bbr`, `sysctl` на
тестовой ноде, только чтение; **локально** — те же чтения на рабочей станции (тоже XanMod); **источники** — URL после
факта, всё открыто 2026-12-05. Что открыть не удалось — в §11. Размеры — как в
[platforms-and-hosts.md](platforms-and-hosts.md): S — до двух дней, M — около недели, L — две–четыре недели.
Ничего не мерилось: замеры v1 против v3 — предложение §8.

**После разбора (тот же день, 2026-12-05).** Разбор описывает состояние на `a5c7b1c`; три пункта §9 пошли в работу
сразу, и текст ниже про них — «как было»:
- §9 п. 1 и 2 — `rayctl check` называет версию BBR (v1, v3, отдельный `bbr3`), абзац про XanMod в руководстве:
  arngory/raycontrol#186. §4.1 («версию не различает») верно до него.
- §9 п. 3 — три переполнения и отрицательный образец RTT перенесены в `third_party/sing-quic` niko-server v0.19.5
  (arngory/niko-server#28), каждое с тестом, который без исправления падает; тот же патч передан клиенту. §6.2
  («на месте») верно до v0.19.5. То же произведение без защиты нашлось при переносе у
  пейсера Brutal (`hysteria/congestion/pacer.go`) — исправляется там же, в v0.19.5.
- Владелец (2026-12-05): BBRv3 — опционально; открытый вопрос — какой алгоритм лучше на сети с потерями. Этим
  занимается отдельный разбор с замерами, `cc-under-loss.md` (§8.2 отсюда — его отправная точка).

## 1. Коротко

- **Сегодня на ноде нет ни одного BBRv3 нашего выбора.** TCP — `bbr` ядра: на стоковых ядрах это v1, на CZ — v3,
  потому что оператор сам поставил XanMod. naive h3 и DoH3 — BBRv1 из quiche в нашем форке quic-go. Hysteria2 —
  BBRv1 из quiche в sing-quic (по умолчанию: RayBrutal у клиента выключен) или Brutal. У сервера slipstream управления
  перегрузкой нет совсем.
- **BBRv3 в основной ветке Linux нет** (master на 2026-12-05). Google держит его в своих ветках; в последней
  (2026-09-16) — отдельным модулем `bbr3` рядом с v1, а не на месте `bbr`.
- **Сам Google пишет, что у v3 ниже скорость при случайных потерях выше 2 %**, и оставляет v1 ради выбора и A/B.
  Наш трафик — мобильные и домашние клиенты через дальние пути с фильтрацией; лучше ли там v3, не знает никто, и
  открытых замеров на таких путях не нашлось.
- **Рекомендация:** ядра не ставим (J-4 в силе); `rayctl check` сообщает версию BBR (S, до MVP); XanMod — выбор
  оператора, с честным описанием (S). Порт v3 в quic-go и sing-quic — не до MVP и только если замер §8 покажет
  выигрыш. До того дешевле и вернее перенести в BBRv1 Hysteria2 четыре исправления, уже сделанные в нашем форке
  quic-go (§6.2).

## 2. Чем v3 отличается от v1 (источники)

| | BBRv1 (Linux mainline, quiche `bbr_sender.cc`) | BBRv3 (google/bbr, draft-ietf-ccwg-bbr-07) |
|---|---|---|
| Реакция на потери | почти никакой: «does not react directly to packet losses»; детектор полисера включается при потерях за интервал выше 20 % | потери за раунд выше `LossThresh` = 2 % — проба полосы зашла слишком далеко; при потерях окно и темп × `Beta` = 0,7 |
| ECN | нет | если соединение ставит ECT, CE обязан считаться перегрузкой; ответ на ECN черновик не задаёт |
| Запас другим потокам | нет | `Headroom` = 0,15 от долгосрочного предела в полёте |
| Детектор полисера | есть (long-term bw) | убран; полисер ловится общей реакцией на потери |
| PROBE_RTT | раз в 10 с, около 2 % полосы | черновик: не больше примерно 1 % полосы |

- Mainline `net/ipv4/tcp_bbr.c` (torvalds/linux master `28a2330`, 2026-12-05; последний тег v7.4-rc5): заголовок
  «does not react directly to packet losses or delays», `bbr_lt_loss_thresh = 50` с комментарием «If lost/delivered
  ratio > 20%, interval is "lossy" and we may be policed», `MODULE_VERSION` нет —
  https://github.com/torvalds/linux/blob/master/net/ipv4/tcp_bbr.c (git.kernel.org отвечает проверкой на бота).
- google/bbr, ветка `v3` (основа 6.13.7, последний коммит 2025-03-18): модуль с именем `bbr`, `BBR_VERSION 3`,
  `MODULE_VERSION(__stringify(BBR_VERSION))`, `bbr_loss_thresh = 2%`, `bbr_beta = 30 %` (снижение на 30 %, то есть
  × 0,7), лицензия Dual BSD/GPL — https://github.com/google/bbr/blob/v3/net/ipv4/tcp_bbr.c,
  https://github.com/google/bbr/blob/v3/README.md.
- v3 — не один файл: ветка меняет ядро TCP (снимок «в полёте» при отправке в `skb`, вызов `skb_marked_lost`, потери
  за интервал в `rate_sample`, флаг `ecn_low` маршрута) — список коммитов ветки `v3`,
  https://github.com/google/bbr/commits/v3. Для `ss -ti` с полями v3 нужен пропатченный iproute2 (README там же).
- Ветка `bbr-v3-2026-09-16-01` (основа 7.1-rc5): коммит `5dee741` «tcp_bbr3: add BBRv3 congestion control» кладёт v3 в
  `tcp_bbr3.c` (имя `bbr3`, `CONFIG_TCP_CONG_BBR3`, по умолчанию выключен), v1 остаётся `bbr`; поле
  `icsk_ca_priv` в этой ветке растёт со 104 до 144 байт на сокет. Причина в сообщении коммита: «BBRv3 generally (but
  not always) has better coexistence with Reno and CUBIC, but has lower throughput with rates of random packet loss
  above 2%. We want to give sites the option to use BBRv1 for now» — https://github.com/google/bbr/commit/5dee74110da3.
- Черновик IETF: draft-ietf-ccwg-bbr-07, 2 ноября 2026, Experimental, WG Document, истекает 6 мая 2027; описывает v3;
  `LossThresh` 2 %, `Beta` 0,7, `Headroom` 0,15; §3.7 про ECN —
  https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/, https://www.ietf.org/archive/id/draft-ietf-ccwg-bbr-07.txt.
- Google, IETF 117 (июль 2023): v3 — TCP для всего публичного трафика google.com; против v1 на TCP google.com и
  YouTube — retransmit rate ниже на 12 %, задержка ниже на 0,2 %, «throughput similar to v1 (within 1% of v1 on
  YouTube)»; QUIC — только A/B; план отправить v3 в mainline в августе 2023 —
  https://datatracker.ietf.org/meeting/117/materials/slides-117-ccwg-bbrv3-algorithm-bug-fixes-and-public-internet-deployment-00.
- Zeynali и др., PAM 2024: с CUBIC v3 «offers little to no room for Cubic flows to co-exist even if flow RTTs are
  similar»; длинный RTT получает больше короткого; при буфере 16×BDP поздний поток выходит на равную долю за 4 с лишним
  минуты. О случайных потерях на странице проекта ничего — https://inet-bbrv3eval.mpi-inf.mpg.de/.
- Bless, Lihotzki, Zitterbart, IFIP Networking 2025 (100 Мбит/с–10 Гбит/с, эталонная реализация Google): один поток
  v3 регулярно добавляет очередь около 0,95 RTTmin, v1 — до 0,25–0,3 RTTmin; проблемы справедливости и медленная
  сходимость, как у v2 — https://dl.ifip.org/db/conf/networking/networking2025/1571125683.pdf.

## 3. Что работает сегодня

| Компонент | Транспорт | Управление перегрузкой | Где видно |
|---|---|---|---|
| Xray (REALITY, XHTTP), naive h2, подписка, API, замер | TCP | `bbr` ядра + `fq` | `internal/deploy/deploy.go:1084-1086` (sysctl, J-4) |
| naive h3, DoH3 (`rayd`) | QUIC, quic-go | BBRv1 форка, `congestion/bbr` | `internal/h3serve/h3serve.go:24,149-154`; оба сервера — один `h3serve`, `cmd/rayd/quic.go:25-27,161,171` |
| Hysteria2 (niko-server) | QUIC, sagernet/quic-go | Brutal, если клиент назвал полосу; иначе BBRv1, профиль `standard` | `third_party/sing-quic/hysteria2/service.go:509-520`, `:184-188` |
| slipstream (DNS-туннель) | QUIC поверх DNS, picoquic | нет: окно `UINT64_MAX` | `src/slipstream_server_cc.c:22-31`, `src/slipstream_server.c:1767` |

Что за `bbr` у ядра:

| Ядро | Что такое `bbr` | Проверено |
|---|---|---|
| Debian 13, 6.12.117-1 (`amd64` и `cloud-amd64`) | v1: модуль (`CONFIG_TCP_CONG_BBR=m`), по умолчанию `cubic`; ни один патч Debian не трогает `tcp_bbr` | `linux-config-6.12_6.12.117-1_amd64.deb` и `linux_6.12.117-1.debian.tar.xz` из deb.debian.org |
| mainline на 2026-12-05 | v1 | §2 |
| XanMod 7.3.6 (CZ, Debian 13.8) | v3: встроен, `version: 3`, `available = reno bbr`, `bbr` + `fq` | CZ |
| XanMod 7.3.7 (рабочая станция) | v3: `/sys/module/tcp_bbr/version` = 3, `tcp_bbr.version=3` в `modules.builtin.modinfo` | локально |

## 4. TCP ноды (ядро)

### 4.1. Сейчас

- raycontrol ядра не ставит: J-4 «XanMod не ставим, только sysctl (BBR, fq, буферы UDP)»
  ([decisions.md](../decisions.md)). `deploy` пишет `net.ipv4.tcp_congestion_control = bbr` и
  `net.core.default_qdisc = fq` (`internal/deploy/deploy.go:1084-1086`).
- `rayctl check` (команды `doctor` нет; проверка — `internal/hostcheck`) смотрит только, есть ли `bbr`: в
  `tcp_available_congestion_control`, `modules.builtin` или `modules.dep` (`internal/hostcheck/hostcheck.go:551-564`,
  совет — `:356`). Версию не различает: CZ и стоковый Debian выглядят одинаково (до arngory/raycontrol#186, см.
  «После разбора»).
- XanMod заменяет v1: на CZ и рабочей станции в списке только `reno bbr`, вернуть v1 без своего модуля нельзя.

### 4.2. Варианты

| | Что | Размер | Кто держит | Цена |
|---|---|---|---|---|
| (а) | Остаёмся на ядре оператора; `rayctl check` пишет версию: `BBR v1` или `BBR v3 (XanMod или google/bbr)`, и `bbr3`, если он есть отдельным модулем | S | мы | ничего, кроме кода проверки; пользы — оператор и мы видим, на чём нода |
| (б) | XanMod — выбор оператора, в руководстве: что даёт, чем платит | S (текст) | XanMod; оператор | см. ниже |
| (в) | Отдельный модуль v3 через DKMS на стоковом ядре | M и постоянно | сообщество | см. ниже |
| (г) | raycontrol ставит XanMod сам | L и постоянно | мы | против J-4; ядро чужого проекта в каждом обновлении ноды |

Как узнать версию для (а), по порядку: `/sys/module/tcp_bbr/version` (есть у встроенного и загруженного модуля с
`MODULE_VERSION`; у v1 нет); иначе строка `tcp_bbr.version=` в `/lib/modules/$(uname -r)/modules.builtin.modinfo`;
иначе `.modinfo` файла `tcp_bbr.ko*` из `modules.dep` (сжатого — через `modinfo`). Нет версии — v1. Если ядро однажды
примет v3 под именем `bbr3` (как в ветке 2026-09-16), sysctl `bbr` из J-4 будет значить v1: проверка должна назвать и
это. Ещё одна строка — в `GET /probe/v1/link` или `rayctl metrics`, если замеры клиентов захочется делить по версии
(§8.3).

XanMod (б), по https://xanmod.org/ на 2026-12-05:
- «Google's BBRv3 TCP congestion control [built-in: tcp_bbr] [default]»; ветки MAIN 7.3, EDGE 7.4, LTS 6.18, RT 6.18.
- Только x86-64 (`x64v1` — только LTS; MAIN и EDGE — `x64v2`/`x64v3`); arm64 на странице нет. APT для Debian и Ubuntu
  (trixie, bookworm — только LTS, noble и др.); пакетов для Rocky и RHEL на странице нет.
- Цена для оператора: чужое ядро вне обновлений безопасности Debian; ARM-VPS и Rocky остаются на v1; v1 на этом ядре
  не выбрать; о Secure Boot на странице ни слова (не проверено, подписаны ли ядра).

DKMS (в): google/bbr DKMS не даёт (README предлагает собрать ядро целиком). hrimfaxi/tcp_bbr_modules — `tcp_bbr3.c`
«через совместимый слой для mainline 5.4–6.6+» и `tcp_bbr1.c`; 5 звёзд, обновлялся 2026-11-30 —
https://github.com/hrimfaxi/tcp_bbr_modules. Ветка v3 меняет ядро TCP (§2), поэтому модуль снаружи — приближение v3,
не он сам. Для лаборатории годится (v1 рядом с v3 на одном ядре), для нод — нет: сборка при каждом обновлении ядра и
подпись модуля при Secure Boot.

## 5. naive h3 и DoH3: форк quic-go

### 5.1. Сейчас

- `congestion/bbr` — BBRv1 quiche (`bbr_sender.cc`, `bandwidth_sampler.cc`) через Clash.Meta и sing-quic
  `congestion_meta2` (`ffca1ff8`); GPL-3.0 из-за Clash.Meta (FORK.md:152-166, `congestion/bbr/doc.go`). Четыре наших
  исправления: три переполнения бит/с × нс и отрицательный образец RTT (FORK.md:238-263, `overflow_test.go`).
- Крючок `Config.CongestionControl` (`congestion/interface.go:94-137`): событие quiche-вида на ACK или таймер потерь —
  подтверждённые и потерянные пакеты с номерами и размерами, `PriorInFlight`, `BytesInFlight`, `LeastUnacked`
  (`:55-73`); `OnPacketSent` с байтами в полёте до пакета (`:109`); `OnAppLimited`, `OnPacketNeutered`.
- Чего крючок не даёт: **ECN-CE** — интерфейс без сигнала, и соединение с подключённым контроллером ECN не ставит
  (`interface.go:91-93`, FORK.md:78-82); **ложные потери** (`OnSpuriousLoss` не передаётся, FORK.md:93-95).
- Сэмплер уже хранит на пакет состояние на момент отправки, в том числе байты в полёте и всего потерянного
  (`congestion/bbr/bandwidth_sampler.go:26-60`): то, из чего v3 считает потери за раунд от `tx_in_flight`.

### 5.2. Откуда брать v3

| Источник | Лицензия | Что это | Ложится на крючок | Оценка |
|---|---|---|---|---|
| quiche (Google) `bbr3_sender.cc/.h` + `bbr2_misc.*` | BSD-3-Clause | `Bbr3Sender` (`kBBRv3`), ответвлён от `Bbr2Sender` 2026-04-18; 13 коммитов, последний 2026-12-02, «precautionary bandwidth probing» из черновика — 2026-11-18; ECN не читает (`num_ect`, `num_ce` закомментированы); «TODO: Implement Recovery» | да: тот же `SendAlgorithmInterface`, тот же `BandwidthSampler`, от `unacked_packets` берёт только `GetLeastUnacked` — у нас это `LeastUnacked` | **лучший кандидат**, но цель движется |
| quiche `bbr2_sender.cc` | BSD-3-Clause | BBRv2 quiche с порогом потерь 0,02 (`quic_bbr2_default_loss_threshold`); его Rust-порт — в cloudflare/quiche `gcongestion/bbr2` (BSD-2-Clause) | да | старее v3, зато устоялся |
| picoquic `bbr.c` | MIT (корень), ISC-вид в файле | «Implementation of the BBR3 algorithm, tuned for Picoquic», по draft-cardwell-iccrg-bbr-02; Hystart вместо STARTUP при RTT выше 250 мс; ECN из учёта ACK | плохо: свой путь уведомлений picoquic, другой сэмплер | как сверка поведения |
| черновик -07 | Revised BSD для кода | псевдокод v3 | через свой сэмплер | эталон для ревью, не для переноса |

- Ссылки: https://github.com/google/quiche/tree/main/quiche/quic/core/congestion_control (main `13e6424`,
  2026-12-05); https://github.com/cloudflare/quiche/tree/master/quiche/src/recovery/gcongestion; picoquic —
  `picoquic/bbr.c:32-60,95-137,2564-2574`, `LICENSE`.
- **Лицензия.** quiche и picoquic — разрешительные, их код можно взять в пакет под GPL-3.0 с их уведомлением
  (`LICENSE.quiche` уже есть). Если v3 переиспользует сэмплер `congestion/bbr`, новый пакет тоже GPL-3.0: для
  raycontrol (GPL-3.0) и niko-server (GPL-3.0-or-later) это не мешает. Чистый BSD-пакет получился бы только с
  сэмплером, заново перенесённым из quiche.
- **Как встроить.** Новый пакет `congestion/bbr3` рядом с `congestion/bbr`, `bbr3.New` — ещё одна `congestion.NewFunc`;
  h3serve выбирает, v1 остаётся. ECN в крючок не добавлять: `Bbr3Sender` quiche его тоже не читает, а draft-07
  ответа на ECN не задаёт (§3.7).
- **Размер — L.** Перенести около 2 850 строк C++ (`bbr3_sender` 1 552, `bbr2_misc` 1 303) и сверить сэмплер с
  текущим quiche (там с 2026-11-13 новое вытеснение старых пакетов). Потом каждое изменение `Bbr3Sender` в quiche —
  наша работа (FORK.md, раздел «Working on it»).
- **Чем доказать.** `sim_test.go` уже моделирует узкое место с буфером и случайными потерями в виртуальном времени
  (FORK.md:283-291): добавить v3 — без потерь держит канал, очередь ниже v1; при 1 % — держит; при 2 и 5 % — видно
  снижение (как обещает Google); рядом с v1 и NewReno — доли. Тесты переполнений и памяти — как у v1
  (`overflow_test.go`, `memory_test.go`, `TestPreAcceptHold` в raycontrol). Потом стенд FORK.md §2 «Lab» (программа в
  один файл, в репозитории её нет) с `-cc bbr3` по матрице §8.

## 6. Hysteria2: sing-quic в niko-server

### 6.1. Сейчас

- Клиент назвал полосу (`request.Rx > 0`) и сервер её не игнорирует — Brutal на min(полоса клиента, `SendBPS`);
  иначе `congestion_meta2.NewBbrSenderWithProfile` (`service.go:509-520`). niko-server задаёт только
  `SendBPS`/`ReceiveBPS` (`nikoserver/hysteria.go:286-287`), профиль BBR не задаёт — `standard`, то есть умолчания
  quiche (`service.go:184-188`, `congestion_meta2/bbr_sender.go:93-143`).
- `congestion_meta2/bbr_sender.go:3` — «src from …quiche…/bbr_sender.cc»: BBRv1.
- **Что работает по умолчанию — BBR, не Brutal.** Полосу клиент называет только при RayBrutal, а он в Niko выключен по
  умолчанию ([speed-v1](../spec/speed-v1.md) §3.3, §2.4). Значит, v1 Hysteria2 — это то, что видит
  большинство загрузок через Hysteria2.

### 6.2. Найдено попутно: исправления форка в sing-quic не попали

Три переполнения и отрицательный образец RTT, исправленные в форке quic-go (§5.1), в `third_party/sing-quic` на месте
(в niko-server v0.19.4; в v0.19.5 исправлены, см. «После разбора»):
`bytesFromBandwidthAndTimeDelta` (`bandwidth_sampler.go:868-871`) и `bdpFromRttAndBandwidth` (`bbr_sender.go:1003-1005`)
множат в int64, `maybeUpdateMinRtt` принимает любой образец меньше текущего (`bbr_sender.go:680-684`). В форке это
давало после паузы в 30 с при 1 Гбит/с «высоту ACK» 861 688 418 байт и окно на максимуме 10 раундов, а отрицательный
образец — min RTT −5 мс на 10 с (FORK.md:241-263). Сработает ли это у Hysteria2 на нодах — не мерилось. Перенос — S–M:
код и тесты уже есть.

### 6.3. Что даст v3

- Только для пути «без полосы» — сейчас это основной путь. Brutal не слушает потерь вовсе; ему v3 не нужен.
- sing-quic у нас в двух местах — копия в niko-server и sing-quic клиента; интерфейс — sagernet/quic-go, не наш
  крючок. v3 пишется один раз как пакет рядом с `congestion_meta2`, и обе копии берут его; для форка quic-go — тот же
  код за тонким переходником (или наоборот). Апстрима, куда это отдать, нет: в SagerNet/sing-quic и apernet/hysteria
  v3 нет (`gh search code` по `bbr3` и `BBRv3`, каталоги `congestion*`, 2026-12-05).
- Размер — L, как §5, плюс расхождение обеих копий с апстримом sing-quic, за которым они идут.

## 7. slipstream и picoquic

- Сервер slipstream: `picoquic_create_and_configure` (`src/slipstream_server.c:1744`) сначала ставит контроллер по
  умолчанию из конфигурации, затем `picoquic_set_default_congestion_algorithm(quic, slipstream_server_cc_algorithm)`
  (`:1767`) заменяет его своим: `alg_notify` на любое событие ставит `cwin = UINT64_MAX`
  (`src/slipstream_server_cc.c:22-31`). Управления перегрузкой нет, ответы идут по опросам клиента через резолверы.
  Так же в выпуске server-v0.3.0.
- picoquic, для справки: голый `picoquic_create` — NewReno (`picoquic.h:1932`, `quicctx.c:692`);
  `picoquic_create_and_configure` без `-G` — `picoquic_bbr_algorithm`, он же при неизвестном имени (`config.c:915-922`).
  Имя `bbr` — `bbr.c` (v3, `BBRLossThresh 0.02`, `BBRBeta 0.7`, `bbr.c:99-101`), `bbr1` и `bbr1L` (v1, второй — с
  реакцией на потери и ECN) — `bbr1.c:1554-1575`. Выбор — по строке `picoquic_get_congestion_algorithm`
  (`quicctx.c:5385-5400`) среди зарегистрированных (`register_all_cc_algorithms.c:42-50`).
- **Делать нечего.** Клиент slipstream по умолчанию `dcubic` (`src/slipstream_client_cli.cpp:13`) — его выбор.

## 8. Лучше ли v3 для нашего трафика

### 8.1. Что известно и что нет

| | Известно | Неизвестно |
|---|---|---|
| Случайные потери | v1 их почти не замечает: наш стенд — QUIC BBRv1 держит 428 Мбит/с из 500 при 56 мс и 0,05 % ([speed-v1](../spec/speed-v1.md) §2.2), 97 Мбит/с из 100 при 56 мс и 1 % в симуляции (FORK.md:286-289). v3 по замыслу снижается, если за раунд теряется больше 2 %; Google сам пишет о снижении скорости выше 2 % | сколько теряют наши клиенты: корзины `udp` в отчётах probe-v1 (`0-1`, `1-5`, `5-20`) по AS есть, но 2 % внутри корзины `1-5` |
| Полисеры | v1 ловит их детектором при потерях выше 20 % за интервал; v3 его убрал и отвечает на потери вообще | есть ли полисеры на путях наших клиентов |
| Справедливость | по Google, v3 уживается с CUBIC лучше v1 «generally (but not always)»; по PAM 2024 — всё равно почти не оставляет CUBIC места; QUIC BBRv1 рядом с TCP BBRv1 на нашем стенде делит канал (FORK.md:321-331) | жалобы соседей по каналу клиента — их нет и не собирается |
| Очередь | v3 сам даёт очередь до ~0,95 RTTmin (IFIP 2025) | что это значит для мобильных буферов |
| Повторы | −12 % у Google на TCP google.com и YouTube | на дальних путях через ТСПУ — нет данных |

Итог: выигрыш v3 для нас — меньше повторов и мягче к соседям; риск — скорость на путях с потерями выше 2 %, ради
которой BBR на ноде и ставили. Без замера решать нельзя.

### 8.2. Замер: матрица netem

Где: TCP — один и тот же сценарий в `rc-node` (Debian 13 стоковый, v1) и в пространстве имён на хосте с XanMod (v3,
`unshare -rn`, как стенд FORK.md); QUIC — когда будет порт, оба контроллера в одном процессе, ядро не важно. На CZ не
мерить: им пользуются другие сессии.

Матрица (каждая клетка 60 с, 3 прогона, полоса 100 Мбит/с, чтобы не упираться в процессор):
- RTT 20, 56, 150 мс; случайные потери 0, 1, 2, 5 % на пути данных;
- буфер: глубокий (1 BDP) и мелкий (0,25 BDP);
- полисер 20 Мбит/с с всплеском 64 КиБ вместо полосы;
- соседний поток CUBIC той же длительности (справедливость: доли и индекс Джейна).

Что записывать: средняя скорость и по секундам, повторы (`ss -ti`: `retrans`), RTT под нагрузкой (ping рядом),
доли двух потоков.

```sh
# три пространства: snd — rtr — rcv; netem и предел — на выходе rtr, у отправителя fq
for n in snd rtr rcv; do ip netns add $n; done
ip link add s0 netns snd type veth peer name r0 netns rtr
ip link add r1 netns rtr type veth peer name c0 netns rcv
ip -n snd addr add 10.9.1.1/24 dev s0; ip -n rtr addr add 10.9.1.2/24 dev r0
ip -n rtr addr add 10.9.2.2/24 dev r1; ip -n rcv addr add 10.9.2.1/24 dev c0
for l in "snd s0" "rtr r0" "rtr r1" "rcv c0" "snd lo" "rtr lo" "rcv lo"; do set -- $l; ip -n $1 link set $2 up; done
ip -n snd route add default via 10.9.1.2; ip -n rcv route add default via 10.9.2.2
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip netns exec snd sysctl -qw net.ipv4.tcp_congestion_control=bbr
tc -n snd qdisc replace dev s0 root fq
# путь данных: RTT/2, потери, полоса, буфер (limit в пакетах: 1 BDP при 100 Мбит/с и 56 мс ≈ 470)
tc -n rtr qdisc add dev r1 root netem delay 28ms loss 1% rate 100mbit limit 470
tc -n rtr qdisc add dev r0 root netem delay 28ms           # путь ACK
# полисер вместо полосы (данные snd→rcv входят в rtr через r0):
#   tc -n rtr qdisc add dev r0 handle ffff: ingress
#   tc -n rtr filter add dev r0 parent ffff: matchall action police rate 20mbit burst 64k drop
ip netns exec rcv iperf3 -s -D; ip netns exec rcv iperf3 -s -D -p 5202
ip netns exec snd iperf3 -c 10.9.2.1 -C bbr -t 60 -i 1 -J > bbr.json &
ip netns exec snd iperf3 -c 10.9.2.1 -p 5202 -C cubic -t 60 -J > cubic.json  # сосед, только для справедливости
ip netns exec snd ss -tin dst 10.9.2.1                                         # retrans, cwnd, bbr:(...)
```

- В `rc-node` — от root, `tcp_cubic` и `tcp_bbr` грузятся сами. На хосте без root в `unshare -rn` модуль не
  загрузить: `cubic` должен быть уже загружен (на XanMod он модулем и по умолчанию не загружен), иначе клетки со
  справедливостью — только в ВМ.
- Ограничение: v1 и v3 здесь на разных ядрах (6.12 против 7.3) и разном железе. Одно ядро — только с модулем
  `bbr1` или `bbr3` из DKMS (§4.2 в) в лабораторной ВМ, не на нодах.
- **Дешёвый первый шаг (не делался):** только TCP, RTT 56 мс, потери 0, 1, 2, 5 %, без полисера и соседа — 4 клетки
  × 2 ядра × 3 прогона по 60 с, около 25 минут, ничего не ставя: `rc-node` уже на стоковом ядре (`test/vm/bench.sh
  node`, затем `bench.sh ssh`), хост — на XanMod. `iperf3` в ВМ — из пакета Debian при `bench.sh net nat`.

### 8.3. С настоящей сети

- `rayctl summary` на CZ: доля отчётов с `udp` в `1-5` и `5-20` по AS — сколько клиентов вообще живут выше порога v3.
- Если (а) из §4.2 сделано и ноды с v1 и v3 есть, `mbps` и `tcp_stall_kib` в отчётах делятся по версии ядра ноды.
- ru→CZ — по правилам сервера ru (только тесты, со стуком); CZ уже на v3, сравнивать не с чем, кроме второй ноды на
  стоковом ядре.

## 9. Рекомендация и порядок

До MVP:
1. `rayctl check`: версия BBR ядра (v1, v3, `bbr3`) — S. Ничего не меняет на ноде, даёт данные для §8.3.
2. Руководство: XanMod — выбор оператора, с ценой из §4.2 (только x86-64, чужое ядро, нет v1, Secure Boot не
   проверен) — S. J-4 не трогаем.
3. Исправления BBRv1 из форка quic-go — в `third_party/sing-quic` niko-server и клиенту (§6.2) — S–M. Это тот же
   код, что уже обошёл ревью и тесты в форке.
4. Дешёвый замер TCP v1 против v3 (§8.2, первый шаг) — когда есть час лаборатории.

После MVP, по итогам замера:
5. Если v3 не хуже v1 при 1–2 % и заметно лучше по повторам и соседям — `congestion/bbr3` в форке quic-go из
   `Bbr3Sender` quiche (L), включать для naive h3 и DoH3 по одному, v1 оставить выбираемым.
6. Тот же код — в sing-quic для Hysteria2 без полосы (L, вместе с 5).
7. При переезде на Rust (roadmap, «После MVP») — смотреть, какой BBR приходит со стеком QUIC; в cloudflare/quiche есть
   BBR2 quiche.

Не делаем:
- XanMod или другое ядро силами raycontrol (против J-4; ARM и Rocky всё равно мимо).
- ECN в крючке quic-go ради v3: ни quiche `Bbr3Sender`, ни draft-07 ответа на ECN не дают.
- Ничего для slipstream.

Риски:
- **Справедливость.** v1 на стоковых ядрах нод уже сейчас; жалоб нет, но их и не собирают. v3 мягче к CUBIC (по
  Google) и всё равно не справедлив (PAM 2024). Брать v3 ради справедливости — значит менять скорость наших клиентов на чужую.
- **Повторы.** Это лишний трафик ноды и пути клиента; у v1 их больше (у Google −12 % с v3 на TCP). Сколько у нас —
  покажет `retrans` в матрице §8.2.
- **Память.** Ядро: +40 байт на TCP-сокет в ветке `bbr3` (`icsk_ca_priv` 104 → 144) — на ноде 512 МиБ незаметно
  ([memory-v1](../spec/memory-v1.md)). QUIC: v3 quiche держит модель сети рядом с тем же сэмплером (88 байт на пакет
  в полёте, FORK.md:204-209) — порядок прежний, мерить `TestSenderHeap` и `TestPreAcceptHold`.
- **Форки.** Сегодня мы держим BBRv1 в форке quic-go; v3 добавит второй контроллер в форк и расхождение в двух
  копиях sing-quic. `Bbr3Sender` в quiche ещё меняется (13 коммитов с апреля, три за последний месяц) — переносить
  с конкретного коммита и сверять при каждом обновлении.

## 10. Для клиентской сессии

- Сервер шлёт загрузки; контроллер клиента управляет выгрузкой. v3 у клиента не требует ничего от ноды, и наоборот.
- sing-quic клиента — тот же `congestion_meta2` (BBRv1 quiche, профили `conservative`/`standard`/`aggressive`,
  `bbr_sender.go:93-143`); у клиента профиль задаётся `BBRProfile` (`hysteria2/client.go:103-107`). В нём те же
  переполнения и отрицательный образец RTT (§6.2) — перенос исправлений полезен и клиенту.
- Если v3 в sing-quic делать, то один раз для обеих сторон (§6.3); профили — настройка Hysteria, в v3 их переносить не
  обязательно (наш форк quic-go их тоже не взял, FORK.md:183-187).
- QUIC Chromium в cronet — это quiche Google; на его main есть `kBBRv3` (`send_algorithm_interface.cc`). Есть ли он
  в версии Chromium клиентской сборки и что включено по умолчанию — не проверено.

## 11. Не проверено

- Отправлял ли кто-нибудь v3 в netdev после 2023 года: lore.kernel.org и git.kernel.org отвечают проверкой на бота.
  Известно только, что в torvalds/linux master на 2026-12-05 v1.
- Ubuntu 24.04 и 26.04, RHEL и Rocky 9/10 (`tcp_bbr` в `kernel-modules-extra`?), Alpine, Proxmox: конфигурации не
  открывались; ожидание v1 — из того, что в mainline v1, а проверенный Debian 13 его не патчит.
- Liquorix, CachyOS и linux-zen с v3 вместо `bbr`: только слова README hrimfaxi/tcp_bbr_modules (там же — отзывы
  пользователей, что v3 хуже v1 на трансграничных путях; отзывы, не замеры).
- Подписаны ли ядра XanMod для Secure Boot.
- Числа статьи PAM 2024 о случайных потерях: открыта только страница проекта.
- Работает ли `rc-node` с `iperf3` из коробки (ВМ не запускалась).
