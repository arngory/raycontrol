# Протоколы и транспорты v1

Статус: **принят** (редакция 2, по решениям из [decisions.md](../decisions.md)).
Подробности реализации протоколов — в SPEC niko-server; здесь — состав, порты и что меняется относительно SPEC.

## Состав v1

| Сервис | Реализация | Класс входа | Доступ | PQ |
|---|---|---|---|---|
| VLESS + REALITY + Vision, self-steal | Xray (форк) | direct, TCP 443 | SPA | X25519MLKEM768 + ML-DSA-65 |
| VLESS encryption (второй слой) | Xray (форк) | поверх REALITY | SPA | ML-KEM-768 |
| XHTTP поверх REALITY (`xhttp-reality`, форма A, с v0.37.1) | Xray (форк), свой процесс | direct, TCP 443 за фронтом, рядом с REALITY | SPA (`open` — у REALITY) | как у REALITY + Vision |
| XHTTP через CDN (`xhttp-cdn`, форма B, с v0.38.0) | `rayd xhttp`, свой процесс, выход в `inner` | CDN, свой TCP-порт; с v0.39.0 и 443, только с адресов CDN | только подсети CDN, без SPA; токен устройства | до CDN — как у CDN, внутри `inner` |
| Hysteria2 masquerade | бэкенд niko-server | direct, UDP 443 | SPA | X25519MLKEM768 |
| Hysteria2 salamander | бэкенд niko-server | direct, UDP 443 | SPA | X25519MLKEM768 |
| NaiveProxy h2 и QUIC | бэкенд niko-server | direct, TCP/UDP 443 | SPA | X25519MLKEM768 |
| DoH / DoH3 | бэкенд niko-server | direct, TCP/UDP 443 | SPA | X25519MLKEM768 |
| Yggdrasil | бэкенд niko-server (ядро yggdrasil-go, выход в `inner`) | direct, TCP 443 | SPA | линк X25519MLKEM768, трафик через `inner` (R4-15) |
| dnstt | бэкенд niko-server (библиотека из форка) | dns, UDP 53 | открыт, ключ туннеля | через `inner` |
| MasterDnsVPN | бэкенд niko-server (библиотека из форка) | dns, UDP 53 | открыт, ключ туннеля | через `inner` |
| olcRTC | движок из форка | rendezvous (Jitsi, Телемост, WB Stream) | входящих нет | через `inner` |
| OpenFlux | движок из форка | rendezvous (сервисы документов) | входящих нет | через `inner` |
| Внутренняя ступень `inner` | бэкенд niko-server или Xray (08, «Следствие 5») | unix socket | только от движков | ML-KEM-768 |

XHTTP: форма A — [spec/xhttp-a-v1.md](../spec/xhttp-a-v1.md), форма B — [spec/xhttp-b-v1.md](../spec/xhttp-b-v1.md).

Не в v1: TrustTunnel, qWDTT, S3 Bypass, TUIC, AmneziaWG, CSQTT, Trojan, VMess.

## Домены

- **Вариант A (по умолчанию)** из SPEC §2.2: свои поддомены для REALITY self-steal, naive и DoH, Hysteria2 masquerade,
  Yggdrasil; делегированные зоны для dnstt и MasterDnsVPN.
- Поддомены выбираются случайно при установке и ротируются (08, «Следствие 1»):
  - DNS: одна wildcard-запись `*.example.com A` + NS-делегирование зон DNS-туннелей, всё вручную у регистратора;
  - сертификаты: wildcard через DNS-01, если у провайдера есть API; иначе — по поддомену в коротком окне ACME.
- **Вариант B** (без домена, REALITY с чужой целью) остаётся из SPEC; naive, DoH и masquerade в нём не поднимаются.
  Цель проверяется при создании сервиса (08, R2-8). С доменом по умолчанию — self-steal на своём сайте-приманке
  (08, R2-12).

## Порты

| Порт | Кто слушает | Доступ |
|---|---|---|
| TCP 443 | `niko-front` (tcpmux); до него — Xray REALITY напрямую (08, R2-7) | после SPA; для всех — только на время ACME |
| UDP 443 | `niko-front` (udpmux) | после SPA |
| UDP 53 | `niko-front` (dnsmux) | открыт, только свои зоны |
| UDP, ротируемый порт из диапазона установки | ядро → NFLOG → `rayspa` | SPA, ответа нет |
| TCP, порт из диапазона установки | `rayd`: подписка и API | после SPA |
| TCP 22 или свой | sshd, только ключи | после SPA; аварийный доступ — 08, D-6 |
| TCP 80 | не используется (только окно ACME HTTP-01, если выбран он) | — |
| TCP/UDP 853 | не открывается | — |

## Отличия от SPEC niko-server

Список изменений для SPEC — в [decisions.md](../decisions.md), «Следствие 3». Кратко:

- неавторизованный адрес получает drop, а не приманку; приманка остаётся для тех, кто прошёл SPA, но не сервис (CGNAT);
- SPA v2 обрабатывает `rayspa`, а не udpmux;
- фронт и бэкенды — отдельные процессы;
- конфиги генерирует raycontrol;
- PQ в TLS обязателен.

## Прочие протоколы

Исследование транспортов белых списков — [transports.md](../research/transports.md).
