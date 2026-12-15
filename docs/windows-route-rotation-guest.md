# Finite route-group selection fixture — TASK159 / REQ160

TASK157 accepted a finite route's kernel expiry; TASK158 accepted two fixed
finite same-key changes by separate original processes. Neither establishes
renewal-free route-group selection. This new fixture is implemented and locally
checked; actual native guest acceptance remains pending.

## Original native scenarios (rejected; see current candidate below)

The Create-only program uses the actual observed sole IPv4 loopback LUID/index
inside a fresh wholly owned WinPE kernel. It creates two TEST-NET `/32` routes
for192.0.2.200/201 with valid5/preferred4. At or after2000ms it creates a distinct
192.0.2.200/31 bridge route with valid8/preferred7. Both old `/32` keys must return
exact1168 before re-creation at or after6500ms, using valid8/preferred7. A distinct
infinite control survives throughout. No Set/Delete/Flush or reserved compartment
API is imported. Partial create failure rejects the whole experiment; no key
cleanup or fallback runs against the host.

[GetBestRoute2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getbestroute2)
receives the original observed LUID/index0, explicit source127.0.0.1, each actual
destination and options0. Each sampled result must match a presently observed
exact A or B prefix/key/metric/lifetime/interface and the original source. During
overlap either observed group is permitted; required actual selection witnesses
are initialA, bridgeB after oldA absence, recreatedA, and recreatedA after bridgeB
absence. This avoids treating mere row presence as selection or assuming timing
at the zero-lifetime boundary. At most160samples/30seconds, Sleep200ms; actual
maximum sample gap is reported. Once replenishment deliberately stops, partial
final expiry is draining, not a claimed two-destination selection sample.
All finite rows must ultimately return exact1168 with the control still alive.

The second fixed program-owned scenario creates a separate `/32` pair for
192.0.2.210/211 with valid5, then attempts an actual duplicate Create. Exact5010
is required; it never advances/replenishes the group. The original properties
must remain until both exact expiry observations, with countdown0 and the
infinite control intact. This is an owned collision fixture, not a foreign
writer or product controller failure test.

The [Create contract](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2)
and [route fields](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2)
are checked against retained pinned SDK headers/import library. New exact static
MSVC binary includes the immutable accepted158 common header. Actual ordinary
host invocation refuses77 before IP APIs; this guard prevents accidental launch
but is not independent guest attestation. The original whole-guest orchestrator
supplies authority.

## Verification and remaining boundaries

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task159_route_rotation.py --self-test
python .idea-to-code/continuous-hardening/artifacts/qa_task159_route_rotation.py --build-only
```

Eight local models, Ruff/format, staticCRT/W4/WX build, exact import surface and
actual host refusal77 pass. Expanded generated-global tests caught a missing
console `stat` binding before remote execution; explicit accepted bindings now
cover both hashing and file metadata, and all generated functions are checked.
The [exclusive build record](../.idea-to-code/continuous-hardening/artifacts/task159-route-build.json)
retains exact source/common-header/binary/compiler/linker/SDK hashes; its pending
native flag is build-only scope and must not be rewritten as acceptance.

Original157/134 noNIC/noDataDisk, readonly ISO/FAT, KVM2GiB2CPU, root/memory/swap,
time/screen/command limits and original guest/cgroup/exporter/pins-before-Guardian
chain remain. Three readonly FAT files are batch, nonce and QAROT.EXE; fsynced
preCPU intent binds exact source/run/payload and fixed profiles. Native errors
stay failures. Actual protected source/run/boot/calling-return/frame records and
genuinely inspected compact console are required before acceptance, with original
coordinator0 and all protected host/backing/media/current93/frozen79/accepted157-
158/historical inputs unchanged. Serial0 cannot become automated output proof.

Sampled route lookup is not packet continuity, a real tunnel, leak prevention,
default-route/IPv6 design, arbitrary foreign persistence, supported host mutation
context, address/DNS/controller, installed client or full VPN acceptance.

## Retained first native failure and diagnostic repair

First `task159-98750d1101` genuinely inspected screen04 records `a_query status0`
and native exit1, without PASS. It does not print the mismatched field or elapsed
time, so no field normalization or routing defect is inferred. Compiled source
is retained as executed-route-source.c in that cohort with original build SHA;
the original build record/QA/frame/logs remain historical and unchanged.
Original guest normal0/299.7062193269958seconds, cgroup/exporter/pins retire before
Guardian5e038505a8b9 normal release/original Job/source-pin release; original
coordinator1 refuses missing successful native observations.

The controlled repair adds bounded actual/expected row identity/prefix/next-hop/
metric/protocol/lifetime/flags and best-source diagnostics on failure. The exact
strict matcher and preabsence/Create-refusal bodies are unchanged. The new
[diagnostic build](../.idea-to-code/continuous-hardening/artifacts/task159-route-diagnostic-build.json)
is exclusive; no original record is overwritten or old guest restarted. Eight
models/static build/local77/Ruff/format pass. Supplemental actual C helper tests
with a fixed in-memory BestRoute stub pass2valid/14invalid cases; these are
mock-only, not native route acceptance. A fresh native diagnostic run is pending.


## Diagnostic counterexample and revised candidate

Actual diagnostic task159-ba34ef0d1b fails the same strict predicate. Protected
screen04 SHA438167b8a25a7980c33b1b3735e2b9095f2e6aa083f35305577202c6d23c394d
shows member1/elapsed2109/recreated0 after bridge creation: queried192.0.2.201/32
has actualLUID6755399441055744/index1/metric256, protocol2LOCAL and infinite
valid/preferred, versus required3NetMgmt/5/4. Loopback/autoconfigure/publish/
Immortal/site are0, age2/origin0. The previous flag hypothesis is not supported.
A boundary-derived local row is a hypothesis consistent with the location and
phase; the observation does not prove a universal Windows internal mechanism.
Original guest0/285.51619017496705seconds/cgroup-exporter-pins precedes Guardian
6b30dd6ed81f normal release/Job/sourcepins; original coordinator1. Exact compiled
C, QA, exclusive diagnostic build and failed observation remain retained.

Current candidate uses200/30 and204/30 A routes under200/29 B, targeting interior
201/205. This topology revision preserves the exact primary matcher and original
time/control/security/resource bounds. New explicit boundary203/32 and207/32
preabsence and phase checks require LOCAL2 rows initially,203absent/207present
in bridge-only phase, both present after A re-creation and after B expiry, then
both exact1168 along with all finite routes. Derived fields are observation,
not cleanup or ownership authority. Missing/wrong/persistent derived rows fail;
no Delete/Set attempt is added. The [new group build record](../.idea-to-code/continuous-hardening/artifacts/task159-route-group-build.json)
is exclusive; previous two build records stay immutable. Fixed preCPU intent
also binds prefixes30/29, interior destinations201205 and boundaries203207.

Eight strict models include false/missing derived lifecycle refusal. Sixteen
supplemental mock-only actual C helper cases pass on the new compiled source;
original strict matcher/preabsence/Create-refusal bodies compare unchanged.
Fresh native candidate remains pending, not accepted traffic or host scope.


### TASK160 causal read-only route-failure survey

TASK159 all three native attempts remain failed; the third derived-bridge
predicate failure does not identify which key changed or establish a final leak.
[New bounded survey](windows-route-failure-survey.md) includes exact frozen159
source and observes all fixed keys for20seconds after its actual failure, with
no subsequent native mutation. Eight models/static build/local77/Ruff pass;
actual survey pending. Survey completion/classification is distinct from
candidate/cleanup/host/traffic/fullVPN acceptance; REQ160 remains unresolved.
Original source/builds/guards/resources/whole-owned retirement remain protected.


### TASK160 final actual route-failure survey

Final task160-4c001dd20b completes observation (original coordinator0), not the
failed TASK159 route candidate. Baseline4984ms: A30pair absent, B29 present,
derived203/207 both LOCAL2/infinite. Last finite B disappears5000ms after
baseline; final20156ms/98samples/1change both derived remain present/infinite,
loopback1/autoconfigure1/Immortal0, control alive. Persistence observed at least
15156ms after last finite absence; indefinite retention/universal mechanism not
proved. Protected actual screen04/source/run/boot/calling-return/frame/manual
witness and original guest/cgroup/exporter/pins-before-Guardian normal retirement
pass; all old/frozen/failed-source/build/host protections unchanged. Eight models,
source/build/local77/Ruff/format/AST/doc links pass. [Exact evidence and limits](windows-route-failure-survey.md).
On-link finite primary routes do not establish complete cleanup; REQ160/MB4
remain incomplete. Investigate actual next-hop/LUID/upstream design before host
execution; no cleanup/traffic/host/fullVPN acceptance follows from survey0.
