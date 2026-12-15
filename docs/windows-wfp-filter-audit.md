# WFP filter contract and ABI audit

TASK152 / REQ153, checked 2026-12-14. This audit prepares the next native design;
it changes no SDK code, system rules, routes, adapters, guards or installed package.
Current dev17 remains the TASK151 frozen77-SDK distribution. Empty sublayer and
worker acceptance does not establish filter, packet or full VPN behavior.

## Supported inputs before execution

`FWPM_FILTER_FLAG_DISABLED` is output-only and cannot be supplied when adding a
filter. It is not a supported placeholder for harmless native tests. A null
sublayer selects the default sublayer; zero conditions apply an action broadly.
Weight can be an explicit64-bit value, a0–15 range index, or automatic; a range
request is not the final assigned weight. Returned filter ID/effective weight
are observations, not caller authority or ownership proofs.
[Microsoft FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)

The management action contract lists block, permit and callout actions. It does
not establish a standalone `CONTINUE` action as a universal harmless Add input;
the similar kernel callout return value cannot substitute for that proof. Permit
is also a policy decision. No such placeholder was executed or integrated.
[Microsoft FWPM_ACTION0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_action0)

Use the user-mode `DWORD` Add contract, not the similarly named kernel `NTSTATUS`
prototype. A read-only transaction cannot add filters. An unregistered callout
can cause blocking; its existence is not a no-op mechanism. The documentation's
unconditional block example must not be copied into a shared test host.
[Microsoft FwpmFilterAdd0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0)

## Original session and transaction limits

Dynamic objects belong to the original session. References to another dynamic
session's objects are not allowed. Explicit transactions provide ACID behavior;
failure of one operation does not automatically abort earlier successful calls.
An abort discards them; ending the session aborts its outstanding transaction.
Lock acquisition timeout differs from RPC cancellation and transaction lifetime.
The documented default acquisition timeout is15 seconds; user-mode transaction
ownership timeout is one hour. Neither supplies the existing worker's finite
pipe or whole-operation deadline.
[Microsoft Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)

A dynamic session cannot delete another session's dynamic filter using its key;
the documented wrong-session result preserves that boundary. A saved GUID, ID
or successful independent query does not reconstruct the original owning engine.
[Microsoft FwpmFilterDeleteByKey0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterdeletebykey0)

## Executed evidence

Run from the repository root:

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task152_wfp_filter_audit.py --self-test
```

Six local models pass, including every selected field offset, union aliases,
constants, changed golden endianness and changed approved public input refusal.
The actual pinned MSVC compiler/linker and SDK10.0.22621 headers independently
compiled and executed a construct-only C oracle. Eight structures match ctypes:

| Type | Bytes | Alignment |
| --- | ---: | ---: |
| GUID | 16 | 4 |
| FWPM_DISPLAY_DATA0 | 16 | 8 |
| FWP_BYTE_BLOB | 16 | 8 |
| FWP_VALUE0 | 16 | 8 |
| FWP_CONDITION_VALUE0 | 16 | 8 |
| FWPM_ACTION0 | 20 | 4 |
| FWPM_FILTER_CONDITION0 | 40 | 8 |
| FWPM_FILTER0 | 200 | 8 |

All16 filter member views, including both context union aliases, and selected
nested scalar/pointer union views have matching offsets/sizes. This is an ABI
fixture, not a complete semantic converter for every value variant. The200-byte
golden is fully initialized and has null pointers; with a nonzero condition
count it is deliberately invalid as an Add input. No WFP API is called. Linked
imports were inspected for policy/network DLLs; no such imports were found.

The exclusive retained evidence is
`.idea-to-code/continuous-hardening/artifacts/task152-wfp-filter-audit.json`,
with original C in `task152-wfp-filter-oracle.c`, approved header/tool hashes,
actual commands, source/executable/output hashes and build-stage logs. Re-running
the full audit refuses to overwrite this evidence. Current93 source/test inputs,
TASK151 frozen79 inputs and older archives were checked unchanged before/after.

## Next native boundary

A short original dynamic transaction with durably recorded intent, original
Add/query/abort and no Commit is a candidate for a separately scoped native test.
Do not hold its write transaction while awaiting parent control or another
session's read: lock contention, RPC loss, original worker retirement and exact
absence still need measured evidence. This task executes none of those calls.

Committed filter effects need separate packet/flow/recovery tests. WFP object
lifetime does not settle shared-route ABA, address/DNS ownership or external
additions to an adapter. History capacity, forced pending records, controller
integration and full VPN remain open. No runtime vulnerability clearance follows
from headers, provenance, a build or this audit.

### TASK153 initial transaction fixture plan (historical pending state)

The fixture uses the genuine original prepared sublayer/engine, exact fsynced
pre-intents and three fixed UDP/loopback/port9 conditions. Four immediate cases
cover explicit abort, original engine-close abort, distinct invalid-layer second
Add with first still visible, and failed exclusive intent creation with no Add.
Commit is neither loaded nor called; no parent control or durable file writes
are performed while the write transaction is alive. Exact C GUID/mask/status
preflight and6strict receipt models pass; backup Windows30 native run is pending.
Current77SDK/93accepted source and frozen79dev17 remain untouched. This is a
fixture experiment, not a product filter executor, committed packet policy,
crash-inside-transaction or fullVPN acceptance.

### TASK153 first failed cohort and correction

First task153-cdb3b84032 passed existing292regressions/old native groups and the
explicit-abort child completed with observed0/original Job/engine closure; own
query saw the uncommitted filter and exact abort0/absence, measured7.192ms. Parent
then correctly refused noncanonical nested JSON supplied by the fixture. The
SDK strict canonical validator was correct and unchanged. Readonly post-failure
diagnostic independently confirms both filter keys exact FILTER_NOT_FOUND/null
and sublayer exact SUBLAYER_NOT_FOUND/null; its own observer closed. All first
artifacts and source remain retained; four-case acceptance is still pending.
Fixture now uses SDK canonical encoding through a shared validated adapter, adds
a meaningful nested-transport/changed-operation regression (7local models), and
reuses proven strict partial-header-write rejection/count checks. Current-source
full native rerun is in progress; no assertion or timing bound was loosened.

### TASK153 final accepted immediate transaction fixture

Final task153-d2c59a2cd9 passes292regressions/0skips plus4new native transaction
cases and all previous native groups on backup Windows30; original coordinator
exit0. Explicit abort/engine-close abort/failed distinct second Add/collision
follow their exact typed paths, canonical fsynced intent/receipt and original
child HANDLE identity match. Parent observes both filterkeys exact not-found
and null plus original sublayer absence; child/observer retire before pins.
Transaction milliseconds: explicit_abort=7.68, engine_close_abort=4.986, failed_second_add=10.121, intent_collision=0.0.
All are below the unchanged2000ms sample bound, not a synchronous cancellation
guarantee. No Commit/active packet test or production SDK filter API exists here.

Eight local strict receipt/intent/handshake models and C GUID/mask/status preflight pass;
current93/frozen79/dev17/old archives/protected facts remain unchanged. The report
now labels uncommitted filtering explicitly and scopes normal Job facts to the
original provider regressions; forced cases retain unknown codes/closure facts.
Earlier cdb3b84032 canonical-fixture failure, e70e25130a remote pass/local missing
helper failure, and29d1cb81f9 complete pass before label correction remain
historical. The final executed coordinator/checker/source hashes match current
bytes. Full controller/packet/route/address/DNS/history/forced recovery and
crash-inside-transaction still require their own development and acceptance.
# TASK155 owned committed packet fixture

[The next fixture](windows-wfp-packet-audit.md) adds an actual committed dynamic
BLOCK only for an exclusively owned loopback UDP target selected by the OS,
with a separate nonmatching control receiver. Eight strict local models pass;
native baseline/block/control/knownclose/recovery and unchanged prior regressions
are in progress. TASK153 remains uncommitted evidence; no product SDK executor,
route/address/DNS or fullVPN completion follows.


### TASK155 final owned-loopback acceptance

Final task155-60c1468d9b passes292regressions/0skips, previous native groups/four
uncommitted paths and one committed packet path; original coordinator0. Independent
parent sees exact committed rule before one known ack. Baseline/control/recovery
17bytes each, target0 during250ms after Commit; send was accepted (silent drop).
Original engine/Job/socket/pins retire and exact independent absence passes.
Eight local models and unchanged current93/frozen79/old protections pass.
[Full evidence and limits](windows-wfp-packet-audit.md). SDK/controller/route/DNS/
fullVPN and forced committed-filter recovery remain incomplete; initial pending
notes above are historical. Parent-held endpoint force design is the next scoped
investigation, not accepted behavior.
