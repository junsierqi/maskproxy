from pathlib import Path
import subprocess
import sys
import json

root = Path('D:/code/maskproxy')
b = root / '.idea-to-code/web-root-fix'
a = b / 'artifacts'
a.mkdir(exist_ok=True)
cli = Path.home() / '.codex/skills/idea-to-code/scripts/idea_to_code_bundle.py'
files = ['backend/include/maskproxy/server.hpp', 'backend/src/main.cpp', 'backend/src/server.cpp', 'backend/CMakeLists.txt', 'tests/api_test.py', 'web/playwright.config.ts', 'README.md', 'docs/architecture.md', 'docs/development.md', 'docs/acceptance.md']
def run(*args):
    return subprocess.run([sys.executable,str(cli),*args,'--root',str(root),'--slug','web-root-fix'],check=True)
if not json.loads((b/'state.json').read_text(encoding='utf-8'))['requirements']:
    run('requirement','add','--id','REQ-1','--description','Fix website 404s on default launch from different working directories; reject missing web builds explicitly and verify the running 8080 website without changing existing data.')
plan='''# Idea
## Original Idea
Fix all web pages returning HTTP 404 while the API remains healthy. Related session: foundation-v1, TASK-1; previous browser tests used an explicit web root and missed the default launch path.

## Requirements
- REQ-1: Reliable default website startup, actionable missing-assets errors, explicit API-only mode and live entrypoint verification with existing database preservation.

## Intake Gate
- Understanding: Repair the observed localhost 8080 website and preserve account data.
- Assumptions: Existing maskproxy.exe owns port 8080; web/dist/index.html exists; the active database is under build/windows/backend/Debug/data.
- Acceptance Criteria: Default launch from executable directory and unrelated directory locates assets; valid explicit web roots work; invalid roots fail before listening; API-only mode is intentional; live homepage/login/console/admin and assets are served; existing database rows are preserved.
- Need Confirmation: no
- Confirmation Reason: User reports a concrete regression in the authorized local implementation; repair and service restart are necessary and reversible.

## Controlled Exploration
- Exploration Needed: no
- Exploration Mode: no-fork
- Trigger: Real requests return health=200 and all website routes=404; source silently omits mounting missing cwd-relative web/dist.
- Constraints: Preserve existing user database and original AGENTS.md; do not change account/security models.
- Planned Scope:
  - Required Now: Fix web asset discovery and startup errors, add launch regressions, restart the local service with the same database and verify real URLs.
  - Deferred: VPN/proxy engines, traffic quotas and language migration are outside this repair.
  - What READY Will Cover: TASK-1 / REQ-1 startup configuration, tests, documentation and live verification.
- Decision:
  - Chosen option: Resolve default assets using executable location and build-source fallback; validate index.html before database initialization; explicit API-only mode.
  - Decision reason: Corrects the demonstrated working-directory dependency without requiring the user to guess paths.
  - Rejected options: Merely telling the user to cd or use Vite would leave the default binary broken.
  - Unverified items: Actual running pages after restart and packaged launch regression are pending validation.
  - Decision adequacy:
    - Alternatives checked: Explicit user command overrides, Vite-only workaround and executable-relative asset discovery.
    - Why selected path is better under current constraints: Corrects ordinary executable startup and avoids silently serving an API-only process when the user expects a website.
    - Not-proven-optimal boundary: A future installer may bundle assets differently; preserve explicit --web-root for that deployment.

## Task Classification
- File changes: yes
- Semantic impact: yes
- Tracking required: yes
- Reason: Startup behavior and running service repair.

## Acceptance Matrix
| ID | User Goal Fit | Acceptance Examples | Counterexamples | Non-Goal Boundaries | Expected Path | Negative/Invalid Inputs | Boundary Cases | State/Persistence | Rollback/Cancellation | Error Reporting | Observability | Real Product Path | Validation Type |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| REQ-1 | Website opens after normal launch | Home and direct private routes serve HTML and assets | Missing index must not silently start a broken website | No quota or data-plane implementation | Executable startup from arbitrary cwd | Invalid web root rejected | API-only remains supported | Preserve existing DB | Stop/restart only identified process | Actionable startup error | Log resolved frontend root | Live localhost 8080 and browser suite | real-product-path |

## Design
- Discover frontend directory independently from process working directory while preserving explicit --web-root semantics and database path semantics.
- Prefer cwd/web/dist, packaged executable/web/dist or executable/web, nearby repository web/dist and configured source-tree build fallback. Require index.html, normalize selected path.
- Missing website assets fail before creating a database; --api-only intentionally disables website serving and is used by API tests.
- Back up active SQLite through the backup API and restart only the confirmed executable, keeping an absolute path to the original database.

## Implementation Plan
Gate Status: READY

### TASK-1: Repair default web startup and verify the live site
Status: pending
Requirements: REQ-1

Files:
'''+''.join('- '+f+'\n' for f in files)+'''
Execution Details:
- Resolve and validate web roots during startup; expose explicit API-only mode and absolute configuration paths in startup output.
- Add subprocess regression tests for packaged defaults, arbitrary cwd and invalid explicit roots; remove explicit web-root from browser server configuration to cover the default launch path.
- Preserve and restart the existing 8080 service against its original database; verify HTML, JS assets and browser flows; update development and acceptance documentation.

Implementation Quality Contract:
- Existing Pattern Evidence: Source evidence in main.cpp, Config.web_root and server.cpp shows cwd-relative lookup and silent missing-directory handling.
- Assumption Handling: Verify current port owner, asset existence, database path and row counts before restarting; do not assume a new DB is equivalent.
- Scope Boundary: Limit scope to TASK-1 REQ-1 file list; defer quota implementation and language changes.
- Real Path / Mock Policy: real-product-path live 8080 and actual Edge browser; fixture-only packaged HTML regressions do not substitute for actual frontend verification.
- Regression Surface: CTest API account tests, launch-path tests, browser suite with default root and actual localhost asset requests.
- Security/Safety Notes: Preserve secrets and existing database; no password reset, no destructive file cleanup; stop only the identified process after backup.
- Shortcut Risk Check: Do not mask missing assets with empty HTML, use a different database silently or claim explicit-root tests cover default startup.
- Reviewer Must Verify: Verify test evidence for launch variants, negative path errors, original data counts and actual frontend loading; compare obvious better alternatives before acceptance.

Done Criteria:
- Launch-path regressions and existing account tests pass; browser suite passes without explicit --web-root.
- Actual localhost 8080 homepage/login/console/admin and referenced assets return 200; prior DB row counts remain intact.
- Documentation explains deterministic discovery, API-only mode and the previously missed verification boundary.

Planned Verification:
- fixture-only: copied executable with minimal packaged assets from unrelated cwd and invalid explicit root checks.
- real-product-path: CTest management tests, real browser suite without --web-root, live 8080 requests and original database row counts.
- source-only: C++ format/build, Vue typecheck for Playwright configuration and updated documentation review.
'''
(b/'00-idea.md').write_text(plan,encoding='utf-8')
for key,start,end in [('requirements','## Requirements\n','## Design\n'),('design','## Design\n','## Implementation Plan\n'),('implementation','## Implementation Plan\n',None)]:
    section=plan.split(start,1)[1]
    if end:section=section.split(end,1)[0]
    path=a/(key+'.md');path.write_text(section,encoding='utf-8')
    run('update','--file',key,'--content-file',str(path))
run('implementation','plan-check','--json')
run('role','record','--role','planner','--covers','REQ-1','--evidence','REQ-1 TASK-1 in 00-idea.md acceptance matrix addresses actual 8080 health=200 and all pages=404; Controlled Exploration selects deterministic frontend root discovery with explicit failure and preserved database. Previous foundation-v1 tests used explicit web-root and did not cover default launch.')
run('implementation','ready','--task','TASK-1')
r=subprocess.run([sys.executable,str(cli),'implementation','enter-task','--root',str(root),'--slug','web-root-fix','--task','TASK-1','--brief'],capture_output=True,text=True,encoding='utf-8',check=True)
(a/'visible.txt').write_text(r.stdout,encoding='utf-8')
(a/'files.txt').write_text('\n'.join(files),encoding='utf-8')
print(r.stdout)
