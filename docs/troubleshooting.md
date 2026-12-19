# Troubleshooting and cleanup

- **Checksum fails or a file is absent** — stop. Obtain a verified matching pair and checksum list from the authorised maintainer.
- **Wrong interpreter or package** — check Python 3.12, the [supported build](compatibility.md) and the printed guardian path. Use an empty environment. Run examples in the extracted root, outside any checkout. Do not put src on the import path.
- **Example module missing** — the wheel provides the library. The source archive provides examples, reference files and tests.
- **Denied or unavailable** — check scope, admission pins, ledger, term, evidence dates and separate role assignments. Never replace missing evidence with a guess.
- **Interrupted session** — stop and follow [reconciliation](security-and-governance.md). Never delete an incident, ledger or pending state to get a passing run.
- **Cleanup** — after successful disposable runs, leave the example directory and remove only your dedicated virtual environment and disposable extracted copy. Keep authorised artifacts, custody, audit and recovery records. No system installation is required.
