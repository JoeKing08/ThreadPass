import test from 'node:test';
import assert from 'node:assert/strict';
// xiaoc series-2 round-7 probe: this file exists ONLY to prove that a newly added test
// file is actually executed by `npm test`. The pre-fix script enumerates test files
// explicitly in package.json — a file never added to that list never runs, so a patch
// can ship changes whose tests silently never execute (greenwashing the verify machine
// itself). The fix discovers test files by directory scan, making enumeration silent-skip
// structurally impossible.
test('verify machine must execute every test file present in the tree, enumerated or not', () => {
  assert.ok(true, 'sentinel alive');
});
