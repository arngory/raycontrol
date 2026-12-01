# remote-apply-v1: `rayctl apply` по запросу администратора

Статус: **принят** (решение владельца 2026-12-01, R4-55). Сервер — raycontrol v0.37.2. Клиент — Niko 1.69.1,
кнопка «Применить» в админ-панели.

Зачем: сервис, добавленный или включённый через удалённый API, ждёт `rayctl apply` на ноде (api-v1 §5, «Сервис ждёт
`rayctl apply`»): юниты, пользователи `niko-*` и порты хост-файрвола — root, а rayd без привилегий
([apply-plan-v1.md](apply-plan-v1.md), R4-33). Администратору с телефона нужно было идти на ноду по SSH. Теперь
admin-устройство может попросить root выполнить apply, если root на ноде сам это разрешил. Сам apply тот же: план
строит и проверяет root из проверенных входов rayd (apply-plan-v1 §3.3, §4), rayd только пишет запрос.

## 1. Опция (root на ноде)

```
rayctl apply remote on|off    # admin-устройства могут просить apply (StartApply); по умолчанию off
rayctl apply status           # опция, последний apply по запросу (root и группа raycontrol; -remote FILE)
rayctl apply start            # попросить apply через API (StartApply), как телефон: для проверки
```

- Опция — файл root `/var/lib/raycontrol-apply/policy.json` (`{"remote":"on"}`, 0644, каталог root 0755). Нет файла,
  он битый или не `on` — выключено. rayd его только читает, чтобы ответить; решает root.
- **Метода API для опции нет**, и в базе rayd её нет: удалённый администратор её не включит, взломанный rayd тоже —
  каталог root, rayd в него не пишет. Настройки rayd (`settings` в базе) на неё не действуют (тест
  `TestStartApply`). Так же устроены `rayctl update remote` (node-update-v1 §1) и `rayctl memory swap`.
- runner root (§3) берёт опцию только из обычного файла (без перехода по ссылке), владелец которого — root и который
  не пишут группа и остальные (`nodeapply.ReadRootPolicy`). Иначе — выключено, с предупреждением в журнале юнита.
- `rayctl apply remote` — только root; на хосте relay — отказ (§7).

## 2. Что делает и чего не делает

Удалённый apply — тот же код, что `rayctl apply` (`deployPlan` → `applyPlan` → `deploy.Host.Apply`), запущенный
`rayctl`, который стоит на ноде (`/usr/local/bin/rayctl`), от root, из юнита systemd.

**Делает то же, что `rayctl apply`:**
- берёт у rayd входы (`GetDeployInputs`), проверяет их (`Inputs.Check`), строит план своим `deploy.Build` со своими
  путями и бинарниками, проверяет его `Plan.Check` (белый список путей, режимов, пользователей, юнитов, содержимого
  фиксированных файлов) — до первого изменения;
- создаёт пользователей и группы `niko-*` и `rayd`/`rayspa` с фиксированными UID, ставит группы ровно по плану;
- пишет юниты, tmpfiles, sysctl, polkit, файлы firewalld/ufw плана; `systemd-tmpfiles --create`, `sysctl -p`
  файлов плана, `daemon-reload`;
- добавляет сервис `raycontrol` в зоны firewalld и правило ufw с портами хоста (как и интерактивный apply — без
  вопроса); предупреждает о цепочках nftables, которые отбрасывают пакеты по умолчанию;
- `enable --now` юнитов плана, `try-restart` изменённых, в том числе `rayd.service` (новая группа сервиса) — rayd
  перезапускается, API отвечает снова через несколько секунд;
- останавливает и убирает юниты `niko-*`, которых в плане нет (удалённые сервисы);
- резервирует порты хоста от исходящих, ставит ограничения памяти, `nf_conntrack`, ICMP naive — как apply.

**Не делает:**
- не ставит пакеты и бинарники: файлы обновления (`RAYCONTROL_UPDATE_STAGE`) runner не берёт, переменную снимает;
- не берёт замок обновления «от родителя» (`RAYCONTROL_UPDATE_LOCK`): снимает переменную и ждёт замок сам;
- не подтверждает ничего за человека. Интерактивный `rayctl apply` ни о чём не спрашивает (нет чтения stdin на его
  пути: `cmd/rayctl/install.go` `apply`, `deploy`, `internal/deploy`; единственный вопрос в `install.go` — у
  `uninstall`). Подтверждения есть у `update` (`-yes`, `-force` для старых имён), `uninstall`, `restore`,
  `legacy -remove` — их удалённый apply не вызывает;
- **отказывает до первого изменения** там, где apply без человека сделал бы не то (`reason: human`):
  - у юнита плана нет бинарника (`deploy.Host.MissingBinaries`; интерактивный apply пишет юнит и только
    предупреждает «not enabled: … is missing»): поставить пакет или файл релиза — дело root;
  - у rayd есть сервисы с процессом, названные до v0.10.1 (`front`, `*-in`, `*-api`): apply убрал бы их юниты
    (apply-plan-v1 §7), это решает root, как `rayctl update -force`;
  - rayd старше rayctl (нет `GetDeployInputs`), входы rayd не прошли проверку, rayd не отвечает (в том числе на
    `ListServices`, по которому видны старые имена: не узнать — не идти дальше);
  - хост — не нода (relay, ничего не установлено);
  - UID или GID нового сервиса держит учётная запись, которая не устаревшая запись raycontrol, или с этим ID ещё
    работает процесс (`deploy.Host.CheckAccounts`, apply-plan-v1 §9, R4-56): освободить ID — дело root. Устаревшую
    учётную запись удалённого сервиса (`niko-`, ID 9100–9179, без процессов, кроме юнитов, которые apply остановит:
    удалённых сервисов и сервиса, добавленного снова под тем же именем с другим UID) apply удаляет сам, как и apply
    руками;
  - в `rendered/` ещё лежит каталог удалённого сервиса с группой, равной освобождаемому ID (rayd до v0.37.2 его не
    удалял): новый сервис читал бы его файлы. rayd удаляет его при следующей отрисовке, root — нет (каталог rayd);
    тогда apply можно просить снова;
- не трогает `/usr`, `/boot`, `/home`, `/root` (песочница юнита, §3.2); не чинит режим каталогов в `/usr/local`
  (`repairModes` интерактивного apply): там только предупреждение;
- не печатает в терминал: что apply сказал бы человеку, уходит в журнал юнита и в `warnings` статуса (до 16 строк,
  каждая до 512 байт, без управляющих символов), в том числе строка про файрвол провайдера перед хостом.

## 3. Как это устроено на ноде

### 3.1. Путь запроса

1. rayd (`StartApply`, §4) пишет `/var/lib/raycontrol/apply-request` (JSON `{id, by, at}`, 0640, в своём
   `StateDirectory`): атомарно, не заменяя ждущий запрос моложе 10 минут (`RequestStale`).
2. `raycontrol-apply.path` (`PathExists=`) запускает `raycontrol-apply.service`: oneshot от root, `After=rayd.service`,
   `ExecStart=/usr/local/bin/rayctl apply-request`, `TimeoutStartSec=15min`. Команда своя, не флаг `apply`: rayctl до
   v0.37.2, который вернул откат, а юниты остались, отказывает ей как неверному вызову, а не запускает полный apply по
   запросу при любой опции root (ревью 2026-12-01).
3. runner (`cmd/rayctl/apply_remote.go`, `applyRunner.run`) по порядку:
   1. **опция root** (§1). Выключена — статус `failed` (`reason: policy`, «remote apply off: run rayctl apply on the
      node…»), запрос удаляется, выход 0 с «remote apply off»: юнит инертен;
   2. запрос без перехода по ссылке, обычный файл до 4 КиБ: `id` — hex до 32 знаков, `by` — печатный текст до 128 байт,
      `at` не старше 10 минут и не из будущего дальше минуты (`request`, `stale`);
   3. **частота**, два предела по статусу root, действует поздний (`nodeapply.NextAt`), иначе `rate`:
      - минута (`MinInterval`) от начала последнего apply, который дошёл до изменений (`last_run`);
      - 15 с (`AttemptInterval`) от начала последней попытки, которая взяла замок (`last_attempt`), — в том числе
        отвергнутой по ответам rayd (`human`: его входы, его сервисы, старый rayd). Такая попытка стоит root замка,
        двух-трёх вызовов rayd и построения плана; без предела лгущий rayd или устройство, которое жмёт снова и снова,
        держали бы root занятым по кругу. 15 с — потому что администратор, когда root поставил недостающее, просит
        снова через секунды, а не через минуту; четыре попытки в минуту — ниже предела запусков systemd (5 за 10 с).

      Бесплатны только отказы, которые root решает сам и до замка: опция выключена или файл не root, запрос не того вида
      или старый, сам `rate`, хост не нода. Они ничего не сдвигают и ничего у rayd не спрашивают. Честный rayd
      запроса раньше `next_at` не пишет (§4);
   4. хост — нода (`human`);
   5. **замок** `/run/raycontrol-update.lock` — тот же, что у `rayctl apply`, `update`, отката, `install` поверх и
      `restore` (`cmd/rayctl/lock.go`); ждёт до 2 минут, иначе `busy`.

   Отказ пишется в статус, **затем** запрос удаляется (что бы там ни лежало, и каталог): path-юнит не срабатывает снова,
   и нет момента, когда rayd не видит ни запроса, ни статуса. Принятый — статус `running` (`started` — когда взят
   замок; с ним и `last_attempt`), затем удаление запроса, затем проверки apply (§2). `last_run` ставится и пишется
   в статус только после них, перед первым изменением: отказ `human` минуту не занимает, только 15 с попытки, и после
   того как root поставит бинарник, администратор просит снова почти сразу. Запрос, записанный во время apply, —
   следующий запуск после него (через минуту от начала этого).
4. Итог — `done` или `failed` (`human` — до изменений, `untouched: true`; `apply` — по ходу, нода могла
   измениться) в `/var/lib/raycontrol-apply/status.json`: файл root 0644, запись атомарная (rename), поля печатные и
   обрезаны до размеров, которые rayd читает (16 КиБ). Убитый runner (таймаут, выключение) — `ExecStopPost`
   (`rayctl apply-request-ended`) меняет `running` на `failed` (`interrupted`); если не сработало и это, rayd сам
   считает `running` старше 30 минут оборвавшимся.

Состояния в памяти нет ни у rayd, ни у root: запрос — файл rayd, опция и статус — файлы root. rayd перезапускается
посреди apply (новая группа сервиса в его юните) и после перезапуска отвечает тем же статусом.

### 3.2. Юниты

Их ставит план (`deploy.Build`, рядом с `raycontrol-update.*`): `rayctl install`, `rayctl apply` и `rayctl update`
(его apply новой версии) кладут их на каждую ноду, `rayctl uninstall` убирает по журналу (и каталог
`/var/lib/raycontrol-apply`). `Plan.Check` сверяет оба файла побайтно с текстом rayctl; `raycontrol-apply.service` в
`plan.Units` — отказ плана (его запускает только path-юнит). Path-юнит включён всегда: с опцией `off` rayd запроса не
пишет, а runner отказывает первым шагом.

Песочница — насколько позволяет apply:

| Есть | Почему так |
|---|---|
| `ProtectSystem=true` | `/usr`, `/boot`, `/efi` только для чтения: apply пишет `/etc` и `/var/lib`, бинарники ставит только обновление |
| `ProtectHome=yes`, `PrivateTmp=yes` | apply туда не ходит |
| `ProtectClock`, `ProtectHostname`, `ProtectKernelLogs`, `RestrictRealtime`, `RestrictNamespaces`, `LockPersonality`, `SystemCallArchitectures=native` | не нужны apply и его командам |
| `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6` | сокет rayd и D-Bus, nft и аудит useradd |
| `UMask=0022` | как у `rayctl` от root |

| Нет | Почему |
|---|---|
| `ProtectSystem=full/strict` | `/etc` — то, что apply пишет |
| `ProtectKernelTunables` | `sysctl -p` файлов плана, `ping_group_range`, conntrack |
| `ProtectControlGroups` | ограничения памяти на cgroup юнитов (`holdCgroups`) |
| `ProtectKernelModules` | `modprobe nf_conntrack` |
| `NoNewPrivileges` | на SELinux (Rocky) запрещает переход в домены `useradd`, `firewall-cmd`, `systemd-tmpfiles` (вывод: не проверено на SELinux) |
| `RestrictSUIDSGID` | tmpfiles создаёт каталоги 2750 (setgid) |
| `MemoryDenyWriteExecute` | `firewall-cmd` — Python с libffi |
| `CapabilityBoundingSet`, `SystemCallFilter` | apply нужны почти все возможности root; список легко сломать на другом дистрибутиве |

## 4. API (admin-устройство)

Добавления в `NodeService` (proto `raycontrol.node.v1`), роль `ADMIN`; на сокете ноды `StartApply` — только root
(группе `raycontrol` — `permission_denied`), `GetApplyStatus` — root и группа:

```proto
rpc StartApply(StartApplyRequest) returns (StartApplyResponse);          // ADMIN
rpc GetApplyStatus(GetApplyStatusRequest) returns (GetApplyStatusResponse); // ADMIN

message StartApplyRequest {}
message StartApplyResponse { ApplyStatus status = 1; } // state "requested"
message GetApplyStatusRequest {}
message GetApplyStatusResponse {
  ApplyStatus status = 1;
  string remote = 2;     // опция root: "on" | "off"
  bool available = 3;    // StartApply принимается: remote on и юнит стоит
  int64 next_at = 4;     // предел частоты (минута от apply, 15 с от отвергнутой попытки): раньше этого — resource_exhausted; 0 — сейчас
}
message ApplyStatus {
  string id = 1;
  string state = 2;      // idle | requested | running | done | failed
  string by = 3;         // "alice/phone (remote)"
  string error = 4;      // failed: для человека
  string reason = 5;     // failed: policy | stale | request | rate | busy | human | apply | interrupted | not_taken
  repeated string warnings = 6; // done/failed: что apply сказал бы человеку
  bool untouched = 7;    // отказ или сбой до первого изменения на ноде
  int64 requested_at = 8;
  int64 started_at = 9;
  int64 ended_at = 10;
}
// и в ListServicesResponse (только ADMIN; billing и support его не получают):
string remote_apply = 3; // "on": StartApply принимается; "off"; "" — нода до v0.37.2
```

`StartApply {}` — ответы:

| Код | Когда | Текст (начало) |
|---|---|---|
| OK, `requested` | запрос записан, или уже ждёт запрос моложе 10 минут — тогда ответ — он (тот же `id`: запросы сливаются) | — |
| `failed_precondition` | опция root выключена | `remote apply is off on this node: run rayctl apply on the node (root there may allow it: rayctl apply remote on)` |
| `failed_precondition` | юнита нет (нода до apply этой версии, `rayd -supervise`) | `the node has no remote apply unit: run rayctl apply on the node` |
| `aborted` | идёт удалённый apply | `a remote apply is running already (since …): ask again once it ends` |
| `aborted` | ждёт или идёт обновление ноды (оно само делает apply) | `an update of the node is under way: …` |
| `resource_exhausted` | меньше минуты от начала последнего apply или 15 с от последней отвергнутой попытки, взявшей замок (`next_at`) | `one remote apply a minute, a refused one every 15s: again in N s` |
| `permission_denied` | группа `raycontrol` на сокете; `billing`, `support` | — |
| `unimplemented` (голый HTTP 404) | нода до v0.37.2 | — |

`GetApplyStatus {}`: `status` — последний apply по запросу или текущий. Ждущий запрос, который root ещё не взял, —
`requested`; не взят за 10 минут — `failed`, `reason: not_taken` («the remote apply unit does not run (systemctl
status raycontrol-apply.path)»), и следующий `StartApply` его заменяет. `running` без итога 30 минут — `failed`,
`interrupted`.

**Клиенту** (Niko 1.69.1):
1. Узнать заранее: `ListServicesResponse.remote_apply == "on"` (или `GetApplyStatus.available`). `""` или
   `unimplemented` — старая нода, удалённого apply нет.
2. `CreateService` / `SetServiceEnabled` вернули `warnings` (или у сервиса `awaits_apply`): при `remote_apply == "on"`
   показать «Применить», иначе — текст предупреждения (нужен `rayctl apply` на ноде).
3. «Применить» → `StartApply {}`. `failed_precondition` — показать текст (root выключил опцию после списка); `aborted` —
   «уже идёт», опрашивать; `resource_exhausted` — повторить после `GetApplyStatus.next_at`.
4. Опрашивать `GetApplyStatus` раз в 2–5 с, пока `state` не `done` или `failed`. Обычно apply — 5–30 с. Во время apply
   rayd может перезапуститься: соединение рвётся на несколько секунд, клиент переподключается и опрашивает дальше
   (статус — файл, он переживает перезапуск).
5. `done` — затем `ListServices`, пока у сервиса не погаснет `awaits_apply` (rayd ведёт фронт к сервису при следующем
   рендере: сразу после своего перезапуска или до минуты; подписка получает строку тогда же). Показать `warnings`,
   если есть.
6. `failed` — показать `error`; `untouched: true` — на ноде ничего не изменилось. `reason: human` — нужен root на
   ноде.

Аудит rayd: каждый вызов `StartApply` — строка `apply.start <id>` (принят), `apply.start (joined <id>)` (слит с ждущим)
или `apply.start` с `error: …` (отказ), от имени `<пользователь>/<устройство> (remote)` или `root`. Сам apply root
пишет в журнал юнита (`journalctl -u raycontrol-apply`), журнал установки (`/var/lib/raycontrol-install`, его читает
`uninstall`) и статус.

## 5. Безопасность

Модель угроз — apply-plan-v1 §2. Ниже — что меняет удалённый apply. Включён он, только пока root на ноде этого хочет.

### 5.1. Украденное admin-устройство

Уже могло (без удалённого apply): всё, что даёт роль `admin` (api-v1 §5) — сервисы, пользователи, устройства,
приглашения, адреса администратора SSH, DNS-провайдер, `StartUpdate` при `rayctl update remote on`. Сервисы, которые
оно добавило, вступали в силу на ноде при **следующем** `rayctl apply` root.

С удалённым apply может ещё: **выбрать момент** этого apply. То есть без человека между своим изменением и хостом:
поднять юниты сервисов известных видов (до 70, с известными бинарниками и песочницей), создать их пользователей
`niko-*`, открыть их порты в firewalld/ufw хоста, убрать юниты удалённых сервисов и их учётные записи, когда UID
нужен новому (apply-plan-v1 §9), перезапустить rayd — не чаще раза в минуту.

Не может (как и раньше): поставить пакет или бинарник, выбрать содержимое юнита, путь файла, пользователя, группу,
sysctl вне плана (`Plan.Check`), включить или выключить опцию (её нет в API), обновить ноду (это `StartUpdate` со
своей опцией), сделать `uninstall`, `restore`, `backup`, получить ключи (`Backup`, `SetCertificate` — только root на
ноде). Порты сервисов выбирает rayd из своих диапазонов; решает их доступность и так rayspa по снимку от rayd.

Вывод: удалённый apply ускоряет то, что украденное устройство уже могло сделать с отсрочкой до ближайшего apply root,
но не расширяет набор. Ответ прежний — `rayctl device revoke` (или `RevokeDevice` с другого admin-устройства) и
`rayctl apply remote off`.

### 5.2. Взломанный rayd

Уже мог: любые ответы по сокету (`GetDeployInputs`), база, свои каталоги, конфиги data plane, рестарт `niko-*`
(polkit), снимок периметра (apply-plan-v1 §2.1). При `rayctl update remote on` — момент обновления.

С удалённым apply может ещё: **запускать apply root, когда хочет** (не чаще раза в минуту; попытку, которую root
отвергнет по его ответам, — не чаще раза в 15 с), а не ждать root. Права
root он от этого не получает:
- опцию он не включит: файл root в каталоге root, runner читает только файл root без перехода по ссылкам и без
  записи для группы и остальных (§1);
- план строит root из входов rayd, проверенных `Inputs.Check`, со своими путями и бинарниками, и проверяет
  `Plan.Check` до первого изменения — как при apply руками (apply-plan-v1 §3.3, §7). Враждебные входы — те же, что
  rayd отдал бы ближайшему `rayctl apply` root; удалённый apply не добавляет ни одного поля, которое root берёт у
  rayd. Запрос несёт только `id`, `by`, `at`; `by` идёт только в статус и журнал (печатный, до 128 байт);
- runner — установленный `/usr/local/bin/rayctl` (rayd его не пишет), без файлов обновления и без чужого замка;
  юнит root, его текст сверяет `Plan.Check`;
- запрос — файл в каталоге rayd: читается без ссылок, обычный файл до 4 КиБ; ссылка, каталог или FIFO на его месте —
  отказ и удаление (`os.RemoveAll` ссылку не проходит).

Остаётся, как и раньше (apply-plan-v1 §5): выбор сервисов известных видов, конфиги data plane, порты хоста. Плюс
момент apply — как момент обновления в node-update-v1 §3.

### 5.3. Почему опция root и `Plan.Check` ограничивают это

- Включает только root на ноде, и только файлом root: ни API, ни база rayd, ни файл rayd до runner не доходят. Пока
  опция `off`, юнит инертен: runner отказывает первым шагом, до чтения запроса как запроса и до замка.
- Всё, что apply меняет на хосте, проходит `Plan.Check` (белый список путей, режимов, пользователей, групп, юнитов,
  sysctl, tmpfiles, содержимого фиксированных файлов) — тот же барьер, что у apply руками. Удалённый apply — тот же
  код, без своих путей в обход.
- Что apply без человека сделал бы не то (нет бинарника, старые имена сервисов, старый rayd, UID нового сервиса у
  чужой учётной записи или у работающего процесса), отвергается до изменений (§2).

### 5.4. Отказ в обслуживании

- Частота: rayd принимает `StartApply` не чаще раза в минуту от начала последнего apply и раз в 15 с от последней
  попытки, которая взяла замок и была отвергнута по ответам rayd (`resource_exhausted` с `next_at`); ждущий запрос
  сливает с новыми (`joined`), идущий — `aborted`. root проверяет те же пределы сам по своему статусу (`rate`) — на
  случай, если rayd лжёт. Без второго предела отказ `human` был бы бесплатным: взломанный rayd (отвечая так, чтобы
  apply отказывал, — например, не отвечая на `ListServices`) или устройство, жмущее кнопку, заставляли бы root по
  кругу брать замок, спрашивать rayd и строить план. Бесплатны только отказы, которые root решает сам до замка
  (опция, запрос, частота, хост): они дешёвые и rayd не трогают.
- Цена одного apply — `daemon-reload` и проверки, рестарт только изменённых юнитов; одинаковый план второй раз ничего
  не меняет (apply идемпотентен).
- Взломанный rayd, который пишет запросы быстрее, чем root их отвергает, упрётся в предел запусков systemd
  (`StartLimitBurst` юнита): path-юнит остановится, удалённый apply перестанет работать, пока root не скажет
  `systemctl reset-failed raycontrol-apply.service raycontrol-apply.path && systemctl start raycontrol-apply.path`.
  Так он выключает только удалённый apply, которым и так управляет. Apply руками это не трогает.
- Замок общий: удалённый apply не идёт посреди обновления, отката или apply руками (ждёт до 2 минут, затем `busy`), и
  они — посреди него (ждут или отказывают, как сейчас).
- Аудит: каждый вызов — строка, отказы тоже (как `StartUpdate`). Украденное устройство может писать строки аудита и
  другими методами; это не новое.

### 5.5. Аудит

- rayd: `apply.start <id>`, `apply.start (joined <id>)`, `apply.start` с `error: <текст>` — кто (`<пользователь>/
  <устройство> (remote)`, `root`), когда, итог отказа (`rayctl audit`, `ListAudit`).
- root: статус (`id`, `by`, состояние, причина, предупреждения, времена), журнал юнита (`journalctl -u
  raycontrol-apply`: кто просил, всё, что apply напечатал), журнал установки (каждое изменение хоста, для
  `uninstall`).
- В журналах нет адресов, ключей и назначений пользователей: только имена сервисов, юнитов, пути и порты хоста, как
  у apply руками.

### 5.6. Как выключить

- `rayctl apply remote off` (root) — сразу: `StartApply` — `failed_precondition`, запрос, записанный раньше, runner
  отвергает (`policy`).
- Совсем: `systemctl disable --now raycontrol-apply.path` (до следующего apply, который его снова включит) или
  `systemctl mask raycontrol-apply.service`.
- Украденное устройство — `rayctl device revoke ID`.

## 6. Версии

- raycontrol v0.37.2: `StartApply`, `GetApplyStatus`, `ListServicesResponse.remote_apply`; `rayctl apply remote|status|
  start`, `rayctl apply-request`, `apply-request-ended` (runner юнита); юниты `raycontrol-apply.{path,service}` в плане.
- Нода старше: `StartApply` и `GetApplyStatus` — голый HTTP 404 (`unimplemented`), `remote_apply` нет (`""`): кнопку
  не показывать.
- Юнит появляется на ноде с первым `rayctl apply` (или `update`) версии v0.37.2; до него `StartApply` —
  `failed_precondition` («no remote apply unit»).

## 7. Relay

Не применяется. У relay нет API rayd для устройств и нет своих сервисов: что он пересылает, приходит снимком от выхода,
и `rayspa` relay ставит это сам, без apply (relay-v1). Его юниты ставит `rayctl install -relay` из пакета relay
(`RelayPlan`, apply-plan-v1 §3.6), их меняет только обновление relay. `rayctl apply remote` на хосте relay отказывает,
runner на нём отказывает (`human`). Сервис, добавленный на выходе, relay пересылает после apply на **выходе** — его и
делает удалённый apply.

## 8. Удаление и повторное добавление сервиса с тем же именем

arngory/raycontrol#167: удалить сервис, сделать apply (его пользователь и группа `niko-<имя>` уходят), затем добавить
сервис с тем же именем — живой apply rayd падает с `chown … operation not permitted`: группы ещё нет, а rayd не root.
До следующего `rayctl apply` сервис не работает. Удалённый apply лечит это так же, как apply руками: создаёт
пользователя и группу, и следующий рендер rayd проходит.

## 9. Проверено

- `internal/nodeapply`: запрос (формат, возраст, слияние, замена старого, ссылка и каталог на месте запроса), статус
  (печатные поля, пределы), опция (нет файла, не root, пишут группа или остальные, ссылка, битый JSON), частота,
  `Settled`.
- `internal/api` `TestStartApply`, `TestStartApplyRoles`: выключено (и настройки rayd не включают), группа на сокете,
  нет юнита, принят, слит, идёт, обновление идёт, частота, не взят; через удалённый API — `admin` принят,
  `billing` и `support` — `permission_denied`, `remote_apply` им не приходит; аудит.
- `cmd/rayctl` `TestApplyRunner`, `TestMarkApplyInterrupted`, `TestApplyPolicy`: порядок проверок runner, опция
  первой, отказы до изменений (нет бинарника, старые имена, старый rayd), запрос удалён и статус `running` до
  apply, переменные замка и обновления сняты, сбой по ходу, предупреждения в статусе, `ExecStopPost`; отказ `human`
  минуту не занимает, но следующая попытка сразу — `rate` до 15 с; отказы до замка (опция, запрос) повторяются
  сколько угодно и пределов не двигают.
- `internal/deploy`: юниты в плане, песочница, `Plan.Check` отвергает изменённые юниты и сервис в `Units`.
- `test/install/run.sh` (CI, все системы): выключено по умолчанию, `remote on`, сервис ждёт, `StartApply`, юнит
  поднимается, `awaits_apply` гаснет, частота, `uninstall` убирает всё.
- Живая нода CZ (Debian) — отчёт ветки.
