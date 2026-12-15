# Isolated foreign address writers — TASK166 / REQ166

Scoped native acceptance passed in `task166-4e23b27e28`, coordinator0. TASK165 established one finite loopback address
and selected host-route expiry only; it did not establish other writers or
generation identity. This task changes task-evidence-only C/QA and external
documentation. Product current95/SDK78/frozen80/README, all old guards and
packages, host adapters/routes/DNS and existing backing/media stay unchanged.

## Decision and bounded profiles

The [Set API](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setunicastipaddressentry)
ignores the supplied creation timestamp. A timestamp cannot become a conditional
write guard by being copied into a row. TASK165's different initial addresses
also had equal timestamps; that observation alone is not same-key ABA evidence.
The [existing upstream audit](windows-network-upstream-audit.md) already rejects
direct Wintun use for this approved core and side-effect scope. No new evidence
justifies reopening it or deleting an adapter to erase foreign entries.

Only a fresh entirely owned noNIC/noDataDisk WinPE kernel may run these profiles:

| Profile | Original finite/control | Separate fixed actor | Required observation |
| --- | --- | --- | --- |
| set | 127.0.0.2 / .3 | Set valid12/preferred10 after2s | Present6s after actor beyond old5s; natural new expiry/selected route post-window |
| recreate | 127.0.0.4 / .5 | Delete, require exact1168, Create12/10 | Same survival/expiry obligations; timestamp recorded as data |
| rapid | 127.0.0.6 / .7 | 16 Delete/1168/Create5/4 cycles | Record full13field equality count and first actual matching pair if any; natural final expiry |

All use /32, manual origins and SkipAsSourceTRUE. Controls are infinite. Parent
performs Create/query only; Set/Delete occur only in the fixed separate actor.
No parent or failure cleanup deletes a saved row. Rapid equality compares the
entire canonical13field row, including timestamp, not timestamp alone. Zero
matches do not establish uniqueness or absence of ABA outside this sample.

Each case retains30s/160samples/200ms bounds. Set/recreate must survive at least
6000ms after the actor and expire9000–15000ms after its completion. Rapid's final
5s row must expire3000–6500ms after actor completion. Selected host-route absence
must last at least5000ms while the control remains infinite. These are bounded
sampled fixtures, not OS deadline guarantees, packet continuity or host recovery.

## Original actor resources and display provenance

One fixed readonly QAFADDR.EXE serves whitelisted parent/actor modes. Original
guest/nonce/loopback guards precede IP/process actions; ordinary hosts refuse77
for all six valid modes. An unnamed original Job with active-process limit1 and
kill-on-last-close binds atomically through PROC_THREAD_ATTRIBUTE_JOB_LIST.
The explicit inherited handle list contains only an owned output duplicate and
NUL input. Child starts suspended, resumes once, uses only original held handles,
has a shared5000ms startup/wait/drain budget, observed exit0 and positive empty
Job before one-time close of each owned handle/attribute allocation. No PID is
opened or adopted. Unknown/failing cleanup cannot produce a successful case.

The parent flushes its own CRT buffer before giving the child an output handle;
the shared file object does not imply shared CRT buffers. The fixed batch writes
separate RAM logs and pauses between cases. Existing Enter-key control advances
only after an actual frame is captured; clearing the current display does not
delete prior logs or screenshots. Three independent source/run/boot/request/
frame-hash/nonce receipts are required. Missing, duplicate or wrong-case frames
refuse aggregate acceptance. Model factories never supply actual observations.

Original KVM/CPU/memory/swap/root192MiB/1200s/300idle/Guardian1500 and readonly
three-file FAT/262144byte executable limits remain. The bounded original-child
header separates Job/IO/handle lifetime from profile logic. Both new files and
the immutable included165source each retain their16384byte per-file bound.
The composed original source and new header, compiler/SDK/library/imports and
all package/runtime inputs are pinned. Full new tools preCPU/final/postflight
equality and original guest/cgroup/exporter/source retirement before Guardian
normal release remain mandatory.

## Validation progress

Eleven explicit observation/script/context/retirement models pass without skips.
They exercise a generated batch with only its real remote dependencies and
missing-case paths before any transport, plus false/missing/reused frames,
wrong selectors, early expiry, insufficient post-window, partial actor retirement,
nullable absence receipts and inconsistent rapid pairs. Ruff/format/AST and
strict staticCRT/W4/WX/ABI/import/ordinary-host refusal are separate source checks.
Actual three native profiles/protected frames and original all-resource
retirement passed in the final cohort below. Earlier pending/failure entries
retain their historical repair-stage meaning.

Current C SHA256
`fa962a8c57d7e34f82e6f139d2b7852c00c82358cab357594c8797962b1159da`;
original-child header SHA256
`8384379a09ea3565e8d89d0fd1a60f637bb379693e483764bc29c96d40c678b9`.
180736byte EXE SHA256
`f82e7c80a4854496430c8f058851537ece9d06d030b208badde1f9b71e4db489`.
Preliminary builds, failed metadata-construction stages and six actual valid-mode
host refusals remain preserved. AST keyword/record-shape and generated helper/
path-expression corrections happened before any guest run. None establishes
native success or changes an assertion/resource limit.

First actual cohort `task166-029b8bc6f3` fails the set profile at
`actor_job_not_drained`, native exit1; later cases did not execute. Actual
screen05/request `cc224c7beae2` SHA256
`b5b949e72b199451de3475db0c5e2da2f65450706575194d43d60a75541c37da`
and executed inputs/build remain preserved in the cohort and
`task166-job-reference-build`. Original guest exits normally0 after580.126337s,
cgroup/exporters retire, Guardian429582fdcd84 normally releases its original Job
and source pins; coordinator exits1 for missing accepted frames. This is failed
native validation, not successful address-lifetime evidence.

The fixture polled Job accounting while retaining original process/thread
handles. [Microsoft accounting documentation](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information)
states that ActiveProcesses decrements after exit and release of process
references. The correction preserves original wait/exit/identity evidence,
closes each original handle once, then requires active0/total1 within the same
5000ms budget. Source ordering assertions and the rebuilt six ordinary-host
refusals pass; a fresh native cohort is still required. No deadline extension,
forced-normal retirement or relaxed assertion is used.

Second cohort `task166-97a9584359` repeats `actor_job_not_drained`/native1
after that ordering correction. Screen04/request `8db3dd962874` SHA256
`da614b5a459068f3d49e09baaa42917862e124f454f1c5fdb8f3f4015ff47d97`
is preserved, as are its four inputs/build in `task166-job-reference-second`.
Original guest normal0/259.405126s, cgroup/exporters and Guardianc34311716574
original Job/source pins retire; coordinator1 rejects acceptance. Thus the
reference-order hypothesis is insufficient. No unreported accounting values
are inferred. A diagnostic rebuild adds original `IsProcessInJob` and exact
total1/active1/terminated0 checks before resuming the child, plus actual final
total/active/terminated/elapsed output on drain failure. The existing positive
active0/total1 and5000ms bounds remain. Fresh native diagnostics remain pending.

Third diagnostic cohort `task166-8de60bde38` actually records initial Job
member1/total1/active1/terminated0, final total2/active0/terminated0 at5000ms.
Screen04/request835b328c4966 SHA256
`d1d3e18e4f12b119f6e7f415a557008e9630110f77303e7f6670219e84572931`
is preserved with its inputs in `task166-job-diagnostic-build`. Native1 and
coordinator1 remain failures; the missing condition was total1, not active0.
The second association's process identity was not measured. Guest normal0/
231.787930s, cgroup/exporters and Guardian751f117b0bef original Job/source pins
retire normally. No full-global final/postflight pass is claimed for these
three failed coordinators, which reject before writing a successful result.

The fixed actor now uses `DETACHED_PROCESS` instead of `CREATE_NO_WINDOW`,
retaining suspended atomic Job creation, explicit original file/NUL handles,
initial member1/total1/active1/terminated0 and final active0/total1 checks.
[Console creation](https://learn.microsoft.com/en-us/windows/console/creation-of-a-console)
documents console detachment. A
[public Q&A](https://learn.microsoft.com/en-us/answers/questions/6034784/windows-job-object-reports-activeprocesses-1-after)
describes an additional conhost association with CREATE_NO_WINDOW; this is a
corroborating hypothesis, not measured identity in our guest. No AllocConsole,
descendant allowance, cumulative-count relaxation or longer deadline is added.
Fresh native verification is still required. Diagnostic omission caused an
extra guest round; recording the failing conjunct is an execution improvement,
not authorization to change the installed idea-to-code skill.

Fourth cohort `task166-b67cd95a00` executes all three native cases successfully
with detached actors. Each original actor verifies initial Job membership/count,
observed exit0 and final active0/total1 before normal handle/Job closure.

| Actual case | Actor elapsed/completed ms | Survival ms/delta | Address expiry ms/delta | Derived post-window ms | Other actual data |
| --- | --- | --- | --- | --- | --- |
| set | 31 / 2031 | 8234 / 6203 | 13781 / 11750 | 5172 | 83samples/gap219, timestamp unchanged |
| recreate | 47 / 2047 | 8094 / 6047 | 13906 / 11859 | 5172 | 83samples/gap234, timestamp changed, precreate1168 |
| rapid | 250 / 2250 | not applicable | 7016 / 4766 | 5140 | 49samples/gap219,16absence/2full13field matches |

The actual rapid first equal pair has timestamp134418030248383102. Both rows
are /32 127.0.0.6 on LUID6755399441055744/index1, family2/manual1+1,
valid5/preferred4/skip1/DAD4/scope0. Equality follows a successful Delete and
exact1168 before Create; complete row equality therefore does not establish
generation identity. No higher-rate/universal collision frequency is inferred.
Set/recreate/rapid screenshots05/06/07 and requests4bdbe18f86ee/e40998f484e0/
8f6911ee881b are actually inspected and individually original-source/run/boot/
request/PNG verified, with recreate/rapid using separate diagnostic directories.
All native exits0; the whole-task result remains **unaccepted**.

The inherited single-frame consumer incorrectly reused `native-console-calling`
and `native-console-returned` filenames across cases. Its immutable archive
correctly refuses second-frame overwrite. Fourth coordinator exits1 at this
consumer, despite original guest normal0/521.308601s and cgroup/exporter/
Guardianbb8752e8da6e original Job/source-pin retirement. No successful full-global
final/postflight result is claimed. Existing archives/failed consumer remain
preserved. The correction names calling/returned archives per fixed kind;
source/owner/boot/request/frame checks stay unchanged. A new explicit tempfile
model executes the actual generated consumer for three different frames,
exact replay and changed-content rejection without any overwrite. Eleven
models pass; a fresh coordinator0/full final checks are still required.

## Final scoped acceptance

Final cohort `task166-4e23b27e28`, guest5b4c85863223 and
Guardian5cad6843891f pass all three native cases, independent protected manual
frames and exact replay. Original coordinator exits0. Guest normally exits0
after419.223888s; cgroup/exporter/source retirement precedes Guardian normal
release with its original Job and source pins retired. Current image/backing,
Windows85/backup protections, installed/frozen packages, current95/frozen80,
media and historical sources/records remain unchanged.

| Case | Actor elapsed/completed ms | Survival ms/delta | Address expiry ms/delta | Derived absent through ms | Samples/max gap ms |
| --- | --- | --- | --- | --- | --- |
| set | 46 / 2046 | 8078 / 6032 | 13875 / 11829 | 19031 | 83 / 219 |
| recreate | 47 / 2047 | 8062 / 6015 | 13844 / 11797 | 18969 | 83 / 219 |
| rapid | 234 / 2234 | not applicable | 7234 / 5000 | 12406 | 50 / 219 |

All final selected address/derived absence statuses are1168, all controls
remain infinite, minimum valid lifetime0 and usable1. All original child
wait/exit0, positive active0/total1 Job drain and one-time closure pass. Set
retains timestamp134418034697890143. Recreate records initial
134418035494468309, post-delete/pre-create1168, new134418035514729377.
Rapid records16 exact absences and3 complete13field equal recreations; the first
pair timestamp134418036351878914 has /32 127.0.0.6, same actual
LUID6755399441055744/index1/family2/manual1+1/valid5/preferred4/skip1/DAD4/scope0.
Its initial timestamp134418036331073411 and final134418036352672483 are separate
observations. No timestamp/equal-row ownership or universal collision rate claim.

Actual inspected and original-source/run/boot/request/PNG verified frames:

- set screen04/request4e72889f4917 SHA256
  `653f98f85e98ec784b2559a3207555b2d2b18f0f1767dba2abceaa82ad900eb4`;
- recreate screen05/request10f97758568d SHA256
  `f5cce6402d769e5c66c1b762b12d4a8cb1e416f25d4d53f8117a1c03af876fa6`;
- rapid screen06/requestb4774b2fee3f SHA256
  `32bc1273f69681607a4bccd0ac578195cfca37f4299312731d2cc7bed5923907`.

Executed QA/source SHA256
`189e16bc1587c9f73a63f47046fd38f9b00a6446d4f7789e54afe55a91bf8a8e`
matches the actual archived coordinator. Complete tools preCPU/final/postflight
files are identical SHA256
`3340b25174c36a4872b9e2f05574af9e622d4a35a29d64c7265d3db634bdf512`.
Build-only provenance retains its original native-accepted=false field; the
separate actual `result.json` is accepted. No frozen record was retroactively
rewritten. Eleven models/strict build/six host77/Ruff checks remain distinct
source evidence. This accepts only the entirely owned loopback kernel fixture;
host/TAP/IPv6/foreign privileged writers, product renewal/executor/DNS/controller,
traffic/full VPN and physical failure remain unverified.

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task166_address_foreign.py --self-test
python .idea-to-code/continuous-hardening/artifacts/qa_task166_address_foreign.py --build-only
```

Same-agent work is not independent review. Host/TAP/IPv6/privileged external
writers, production renewal/executor/DNS/controller, traffic and full VPN remain
unverified. No timestamp, PID, snapshot or successful sample grants ownership.
