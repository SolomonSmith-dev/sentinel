## Parent

the spec issue (draft, not on GitHub yet)

## What to build

CI runs the synthetic detection eval on every pull request and fails when the published rates drift without an update to the published table.

## Acceptance criteria

- [ ] CI runs the existing offline trainer on its built-in synthetic set. No key and no spend
- [ ] The gate compares benign false-positive rate, scan recall, and flood recall to the published table
- [ ] A change in any of those three rates fails CI unless the published table changes in the same change
- [ ] The published notes still say these rates are not a measured detection rate on real traffic
- [ ] The gate does not add a new test framework

## Blocked by

- None (can start immediately)
