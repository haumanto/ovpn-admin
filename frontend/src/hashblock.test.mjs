// Unit test of the password hash status block (hashblock.js). No dependency, no browser:
//   node --test frontend/src/hashblock.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { hashBlockFor } from './hashblock.js';

// the failing line prints a local time: the test pins the zone so it reads the same on every host
process.env.TZ = 'UTC';

var base = function(over) {
  return Object.assign({
    state: 'clear', checkedAt: '2026-12-05T08:00:00Z', ageSeconds: 7200, stale: false, scheduled: true,
    requiredCost: 12, accounts: 3, belowTotal: 0, below: [], detail: '', applier: { state: 'ok' }
  }, over);
};
var debtRows = [{ user: 'alice', cost: 4 }, { user: 'bob', cost: 10 }];
var lines = function(out) {
  return out.head.concat(out.tail);
};
var FAILING = { state: 'failing', since: '2026-12-05T05:30:00Z' };

// ---- the strings QA verified character for character: they must not move ----

test('verified strings: normal states keep their exact text', function() {
  var cases = [
    [base({}), 'master', ['All 3 accounts with a password hold a hash of bcrypt cost 12 or more (checked 2 hours ago).']],
    [base({ state: 'debt', belowTotal: 2, below: debtRows }), 'master', [
      '2 of 3 accounts hold a password hash below bcrypt cost 12 (checked 2 hours ago).',
      'A hash is raised after that user\'s next successful password login. For an account that will not log in again, set a new password or delete it.']],
    [base({ state: 'debt', belowTotal: 2, below: debtRows }), 'slave', [
      '2 of 3 accounts hold a password hash below bcrypt cost 12 (checked 2 hours ago).', 'Fix it on the master.']],
    [base({ state: 'off', accounts: 0 }), 'master', ['Password authentication is off and there is no users.db: nothing to check.']],
    [base({ state: 'fail', detail: 'boom' }), 'master', ['The last password hash check failed (2 hours ago): boom']],
    [base({ state: 'never', ageSeconds: undefined }), 'master', ['Password hashes have not been checked on this panel yet. The first check runs 10 minutes after a start.']],
    [base({ state: 'never', scheduled: false }), 'master', ['Password hashes are not checked: the scheduled self-test is off (OVPN_SELFTEST_ENABLED=false). Run `ovpn-admin --selftest` to see them.']],
    [base({ stale: true, ageSeconds: 90000 }), 'master', [
      'Password hashes were last checked 1 day ago. The result below may be out of date.',
      'At that time all 3 accounts with a password held a hash of bcrypt cost 12 or more.']],
    [base({ state: 'debt', stale: true, ageSeconds: 90000, belowTotal: 2, below: debtRows }), 'master', [
      'Password hashes were last checked 1 day ago. The result below may be out of date.',
      'At that time 2 of 3 accounts held a password hash below bcrypt cost 12.',
      'A hash is raised after that user\'s next successful password login. For an account that will not log in again, set a new password or delete it.']],
    [base({ state: 'off', stale: true, ageSeconds: 90000 }), 'master', [
      'Password hashes were last checked 1 day ago. The result below may be out of date.',
      'At that time password authentication was off and there was no users.db: nothing to check.']],
    [base({ state: 'debt', ageSeconds: 5, belowTotal: 2, below: debtRows }), 'master', [
      '2 of 3 accounts hold a password hash below bcrypt cost 12 (checked less than a minute ago).',
      'A hash is raised after that user\'s next successful password login. For an account that will not log in again, set a new password or delete it.']],
    [base({ state: 'debt', applier: FAILING, belowTotal: 2, below: debtRows }), 'master', [
      'The password re-hash is failing since 2026-12-05 05:30. Hashes waiting to be raised stay below bcrypt cost 12. Run the self-test for the reason.',
      '2 of 3 accounts hold a password hash below bcrypt cost 12 (checked 2 hours ago).',
      'A hash is raised after that user\'s next successful password login. For an account that will not log in again, set a new password or delete it.']]
  ];
  cases.forEach(function(c) {
    assert.deepEqual(lines(hashBlockFor(c[0], c[1])), c[2]);
  });
});

// ---- Defect 1: an answer without a usable age never claims a time ----

var NO_AGE = [undefined, null, 'soon', NaN, Infinity, -5];
var STATES = [
  base({ state: 'clear' }),
  base({ state: 'debt', belowTotal: 2, below: debtRows }),
  base({ state: 'fail', detail: 'boom' }),
  base({ state: 'off' }),
  base({ state: 'clear', stale: true }),
  base({ state: 'debt', stale: true, belowTotal: 2, below: debtRows }),
  base({ state: 'clear', applier: FAILING }),
  base({ state: 'debt', applier: FAILING, belowTotal: 2, below: debtRows }),
  base({ state: 'fail', detail: 'boom', applier: FAILING })
];

test('no age: no line says "ago" and no line has a doubled space', function() {
  NO_AGE.forEach(function(bad) {
    STATES.forEach(function(st) {
      var d = Object.assign({}, st, { ageSeconds: bad });
      if (bad === undefined) {
        delete d.ageSeconds;
      }
      lines(hashBlockFor(d, 'master')).forEach(function(line) {
        var where = JSON.stringify({ state: d.state, stale: d.stale, applier: d.applier.state, ageSeconds: String(bad) });
        assert.ok(!/\bago\b/.test(line), 'claims a time without an age ' + where + ': ' + line);
        assert.ok(!/ {2}/.test(line), 'doubled space ' + where + ': ' + JSON.stringify(line));
        assert.ok(!/\(checked\s*\)/.test(line), 'empty bracket ' + where + ': ' + line);
      });
    });
  });
});

test('no age: never the all-clear sentence, the result is said to be of an unknown time', function() {
  var out = hashBlockFor(base({ ageSeconds: undefined }), 'master');
  assert.equal(out.warn, true);
  assert.deepEqual(lines(out), [
    'Password hashes were last checked at an unknown time. The result below may be out of date.',
    'At that time all 3 accounts with a password held a hash of bcrypt cost 12 or more.'
  ]);
  lines(out).forEach(function(line) {
    assert.ok(!/accounts with a password hold a hash/.test(line), line);
  });
});

test('no age: debt keeps the count and says the time is unknown', function() {
  var out = hashBlockFor(base({ state: 'debt', ageSeconds: null, belowTotal: 2, below: debtRows }), 'master');
  assert.equal(out.warn, true);
  assert.deepEqual(out.head, [
    'Password hashes were last checked at an unknown time. The result below may be out of date.',
    'At that time 2 of 3 accounts held a password hash below bcrypt cost 12.'
  ]);
});

test('no age: a failed check does not claim a time either', function() {
  var out = hashBlockFor(base({ state: 'fail', ageSeconds: undefined, detail: 'boom' }), 'master');
  assert.deepEqual(out.head, ['The last password hash check failed (at an unknown time): boom']);
});

// ---- Defect 3: applier failing and a fresh clear observation ----

test('applier failing + fresh clear: the sentence carries the age and says the failure is current', function() {
  var out = hashBlockFor(base({ applier: FAILING }), 'master');
  assert.equal(out.warn, true);
  assert.equal(out.head.length, 2);
  assert.match(out.head[0], /^The password re-hash is failing since /);
  assert.equal(out.head[1],
    'Checked 2 hours ago: all 3 accounts with a password held a hash of bcrypt cost 12 or more. The failure above is current; this result is not.');
  lines(out).forEach(function(line) {
    assert.ok(!/accounts with a password hold a hash/.test(line), line);
  });
});

test('applier failing + old clear: unchanged, the stale line speaks first', function() {
  var out = hashBlockFor(base({ applier: FAILING, stale: true, ageSeconds: 90000 }), 'master');
  assert.deepEqual(out.head.slice(1), [
    'Password hashes were last checked 1 day ago. The result below may be out of date.',
    'At that time all 3 accounts with a password held a hash of bcrypt cost 12 or more.'
  ]);
});

// ---- Defect 2: one time, the one the server measured ----

test('the age is the one ageSeconds the answer carries, not a second clock', function() {
  // checkedAt says 2020, ageSeconds says 2 hours: the text follows ageSeconds, the browser clock is not read
  var out = hashBlockFor(base({ checkedAt: '2020-01-01T00:00:00Z', ageSeconds: 7200 }), 'master');
  assert.deepEqual(out.head, ['All 3 accounts with a password hold a hash of bcrypt cost 12 or more (checked 2 hours ago).']);
});

test('text only: names with markup stay strings', function() {
  var out = hashBlockFor(base({ state: 'debt', belowTotal: 1, below: [{ user: '<img src=x onerror=1>', cost: 4 }] }), 'master');
  assert.equal(out.list[0].user, '<img src=x onerror=1>');
  assert.equal(typeof out.list[0].user, 'string');
});

// ---- main.js and the module agree: a name moved out of main.js must be imported there ----

test('main.js imports every name of hashblock.js that it uses', function() {
  var dir = dirname(fileURLToPath(import.meta.url));
  var mod = readFileSync(join(dir, 'hashblock.js'), 'utf8');
  var main = readFileSync(join(dir, 'main.js'), 'utf8');
  var exported = Array.from(mod.matchAll(/^export var (\w+) =/gm)).map(function(m) { return m[1]; });
  assert.ok(exported.length >= 7, 'exports found: ' + exported.join(','));
  var importLine = main.match(/^import \{([^}]*)\} from '\.\/hashblock\.js'/m);
  assert.ok(importLine, 'main.js has no import from ./hashblock.js');
  var imported = importLine[1].split(',').map(function(n) { return n.trim(); });
  exported.forEach(function(name) {
    var uses = new RegExp('\\b' + name + '\\b').test(main.replace(importLine[0], ''));
    assert.ok(!uses || imported.indexOf(name) >= 0, 'main.js uses ' + name + ' but does not import it');
    assert.ok(!new RegExp('^var ' + name + ' =', 'm').test(main), 'main.js still defines ' + name);
  });
});
