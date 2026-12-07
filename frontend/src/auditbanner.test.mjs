// Unit test of the connection-events banner (auditbanner.js) and of its loader in main.js. No dependency, no browser:
//   node --test frontend/src/auditbanner.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AUDIT_STATES, auditBannerFor, auditErrorLine } from './auditbanner.js';

var here = dirname(fileURLToPath(import.meta.url));
var mainJS = readFileSync(join(here, 'main.js'), 'utf8');

var whole = function(b) {
  return b.strong + b.rest;
};

// ---- the four texts and the fifth line, word for word ----

test('state failing: the text, the error class, the age in the route\'s own wording', function() {
  var b = auditBannerFor({ state: 'failing', age: 'under a minute', reason: 'not permitted, as with an immutable flag', fix: 'on the host, remove the immutable flag from the file or its directory (chattr -i)', append: 'eperm', space: 'ok' }, '');
  assert.equal(b.kind, 'error');
  assert.equal(b.strong, 'The connection hooks could not append to their event file when tested under a minute ago');
  assert.equal(whole(b), 'The connection hooks could not append to their event file when tested under a minute ago (not permitted, as with an immutable flag). While that lasts, new logins are not recorded: last login and login history may be empty or out of date. Fix: on the host, remove the immutable flag from the file or its directory (chattr -i).');
});

test('state unproven: the text, a warn banner', function() {
  var b = auditBannerFor({ state: 'unproven', age: '3 min', reason: 'writing beside the event file failed: no space left on device, or no free inode', fix: 'free space in the host directory mounted as the audit directory' }, '');
  assert.equal(b.kind, 'warn');
  assert.equal(b.strong, 'It is not proven that connection events are being recorded: the write test did not pass 3 min ago');
  assert.equal(whole(b), 'It is not proven that connection events are being recorded: the write test did not pass 3 min ago (writing beside the event file failed: no space left on device, or no free inode). Last login and login history may be out of date. Fix: free space in the host directory mounted as the audit directory.');
});

test('state blind: the text, a warn banner', function() {
  var b = auditBannerFor({ state: 'blind', reason: 'there is no record audit-probe.json', fix: 'give both containers the same state directory (OVPN_STATE_DIR)' }, '');
  assert.equal(b.kind, 'warn');
  assert.equal(b.strong, 'It is not proven that connection events are being recorded:');
  assert.equal(whole(b), 'It is not proven that connection events are being recorded: there is no record audit-probe.json. Last login and login history may be out of date. Fix: give both containers the same state directory (OVPN_STATE_DIR).');
});

test('the route did not answer and there is no earlier answer: the fourth text, a warn banner', function() {
  var b = auditBannerFor(null, 'Network Error');
  assert.equal(b.kind, 'warn');
  assert.equal(b.strong, 'Could not check whether connection events are being recorded');
  assert.equal(whole(b), 'Could not check whether connection events are being recorded (Network Error). Last login and login history may be out of date.');
});

test('state ok: no banner; no answer and no error yet: no banner', function() {
  assert.equal(auditBannerFor({ state: 'ok', age: 'under a minute', append: 'ok', space: 'ok' }, ''), null);
  assert.equal(auditBannerFor(null, ''), null);
  assert.equal(auditBannerFor(undefined, ''), null);
});

test('the fifth text: a reload that failed, word for word, and an empty string when it did not fail', function() {
  assert.equal(auditErrorLine('Network Error'), 'Could not check again whether connection events are being recorded (Network Error). What this banner says about that is from an earlier check.');
  assert.equal(auditErrorLine(''), '');
});

test('an earlier answer stays on screen when a later load fails: the banner does not change, only the error line is added', function() {
  var d = { state: 'failing', age: '2 min', reason: 'permission denied', fix: 'restart the openvpn container, which sets owner and mode of the file and its directory' };
  assert.deepEqual(auditBannerFor(d, 'timeout of 5000ms exceeded'), auditBannerFor(d, ''));
  assert.notEqual(auditErrorLine('timeout of 5000ms exceeded'), '');
  // an ok answer then a failed load: no banner, and the line says that the "banner" is from an earlier check
  assert.equal(auditBannerFor({ state: 'ok' }, 'timeout'), null);
});

test('the banner has no button and holds no markup: every string is text', function() {
  var b = auditBannerFor({ state: 'unproven', age: '1 min', reason: '<b>x</b>', fix: '<i>y</i>' }, '');
  assert.ok(whole(b).includes('<b>x</b>'), 'the reason is kept as text');
  assert.equal(typeof b.strong, 'string');
  assert.equal(typeof b.rest, 'string');
  assert.deepEqual(Object.keys(b).sort(), ['kind', 'rest', 'strong']);
});

test('the four states of the route are the states the page knows', function() {
  assert.deepEqual(AUDIT_STATES, ['ok', 'failing', 'unproven', 'blind']);
});

// ---- the loader in main.js: one request at a time, called at the mount and from the user-list load, no timer ----

// the source of one method of the Vue options object: from `name: function(` to its closing brace
var methodSource = function(name) {
  var start = mainJS.indexOf('\n    ' + name + ': function(');
  assert.ok(start >= 0, name + ' is not in main.js');
  var open = mainJS.indexOf('{', start);
  var depth = 0;
  for (var i = open; i < mainJS.length; i++) {
    if (mainJS[i] === '{') depth++;
    if (mainJS[i] === '}') {
      depth--;
      if (depth === 0) {
        return mainJS.slice(mainJS.indexOf('function', start), i + 1);
      }
    }
  }
  throw new Error('unterminated ' + name);
};

var loaderWith = function(request) {
  var src = methodSource('loadAuditAppend');
  var axios = { request: request };
  var axiosCfg = function(url) { return url; };
  var trimPeriod = function(s) { return String(s).replace(/\.$/, ''); };
  var errorMessage = function(e) { return e && e.message ? e.message : String(e); };
  // eslint-disable-next-line no-new-func
  var make = new Function('axios', 'axios_cfg', 'trimPeriod', 'errorMessage', 'AUDIT_STATES', 'return ' + src);
  return make(axios, axiosCfg, trimPeriod, errorMessage, AUDIT_STATES);
};

test('loader: two calls at one time make one request, and the next load asks again', async function() {
  var calls = [];
  var release;
  var loader = loaderWith(function(cfg) {
    calls.push(cfg);
    return new Promise(function(resolve) { release = function() { resolve({ data: { state: 'failing', age: 'under a minute', reason: 'r', fix: 'f' } }); }; });
  });
  var vm = { auditAppend: null, auditAppendError: '', auditAppendPromise: null };
  var p1 = loader.call(vm);
  var p2 = loader.call(vm);
  assert.equal(calls.length, 1, 'one request for two calls');
  assert.equal(calls[0], 'api/audit-append');
  assert.equal(p1, p2);
  release();
  await p1;
  assert.equal(vm.auditAppend.state, 'failing');
  assert.equal(vm.auditAppendError, '');
  assert.equal(vm.auditAppendPromise, null);
  var p3 = loader.call(vm);
  assert.equal(calls.length, 2, 'a later load asks again');
  release();
  await p3;
});

test('loader: a failed load keeps the earlier answer and sets its own error; a good load clears the error', async function() {
  var fail = true;
  var loader = loaderWith(function() {
    return fail ? Promise.reject(new Error('Network Error')) : Promise.resolve({ data: { state: 'ok' } });
  });
  var vm = { auditAppend: { state: 'failing', age: '1 min', reason: 'r', fix: 'f' }, auditAppendError: '', auditAppendPromise: null };
  await loader.call(vm);
  assert.equal(vm.auditAppend.state, 'failing', 'the earlier answer stays');
  assert.equal(vm.auditAppendError, 'Network Error');
  fail = false;
  await loader.call(vm);
  assert.equal(vm.auditAppend.state, 'ok');
  assert.equal(vm.auditAppendError, '');
});

test('loader: an answer that is not one of the four states is a failed load, not a banner', async function() {
  var loader = loaderWith(function() { return Promise.resolve({ data: { state: 'surprise' } }); });
  var vm = { auditAppend: null, auditAppendError: '', auditAppendPromise: null };
  await loader.call(vm);
  assert.equal(vm.auditAppend, null);
  assert.equal(vm.auditAppendError, 'unexpected response');
  loader = loaderWith(function() { return Promise.resolve({ data: '<html>' }); });
  await loader.call(vm);
  assert.equal(vm.auditAppendError, 'unexpected response');
});

test('loader: no timer, and it is called when the page is mounted and from the user-list load', function() {
  var src = methodSource('loadAuditAppend');
  assert.ok(!/setInterval|setTimeout|requestAnimationFrame/.test(src), 'the loader has no timer');
  assert.ok(!/api\/selftest/.test(mainJS), 'the page does not call api/selftest');
  var mounted = mainJS.slice(mainJS.indexOf('  mounted: function () {'), mainJS.indexOf('this.getServerSetting();'));
  assert.ok(mounted.includes('this.loadAuditAppend();'), 'mounted calls the loader');
  var users = methodSource('loadUsers');
  assert.ok(users.includes('_this.loadAuditAppend();'), 'the user-list load calls the loader');
  assert.ok(users.indexOf('_this.loadAuditAppend();') < users.indexOf('_this.fetchUsers()'), 'it is started beside the load of the bans');
  assert.equal((mainJS.match(/axios_cfg\('api\/audit-append'\)/g) || []).length, 1, 'one place asks the route');
});

test('the hash block and its loader are as they were', function() {
  var hash = methodSource('loadHashCost');
  assert.ok(hash.includes("axios_cfg('api/hash-cost')"));
  assert.ok(!hash.includes('AuditAppend'), 'the loader of the hash block does not touch the banner');
  assert.ok(mainJS.includes("import { pad2, plural, formatLocal, daysSpan, HASH_STATES, hashBlockFor } from './hashblock.js'"));
});
