// The password hash status block of the Users view: the pure builder and the helpers it uses.
// main.js imports from here; node --test frontend/src/hashblock.test.mjs tests it without a browser.

export var pad2 = function(n) {
  return (n < 10 ? '0' : '') + n;
};

export var plural = function(n, unit) {
  return n + ' ' + unit + (n === 1 ? '' : 's');
};

// 'YYYY-MM-DD HH:MM[:SS]' in the browser time zone.
export var formatLocal = function(date, seconds) {
  var s = date.getFullYear() + '-' + pad2(date.getMonth() + 1) + '-' + pad2(date.getDate()) +
    ' ' + pad2(date.getHours()) + ':' + pad2(date.getMinutes());
  return seconds ? s + ':' + pad2(date.getSeconds()) : s;
};

// 12 days / 2 months / 3 years (30-day months, floor, at least 1)
export var daysSpan = function(days) {
  if (days < 30) {
    return plural(days, 'day');
  }
  if (days < 365) {
    return plural(Math.max(1, Math.floor(days / 30)), 'month');
  }
  return plural(Math.floor(days / 365), 'year');
};

// ---- password hash status block (SPEC rehash-severity 4, "What the block shows") ----

export var HASH_STATES = ['never', 'clear', 'debt', 'fail', 'off'];

// A span of seconds for '<age> ago': '5 minutes', '3 hours', '2 days'. Only for a number that is an age.
export var ageSpan = function(seconds) {
  var s = Math.max(0, Math.floor(Number(seconds) || 0));
  if (s < 60) {
    return 'less than a minute';
  }
  if (s < 3600) {
    return plural(Math.floor(s / 60), 'minute');
  }
  if (s < 86400) {
    return plural(Math.floor(s / 3600), 'hour');
  }
  return daysSpan(Math.floor(s / 86400));
};

// The one time the block speaks of is the time of the check: the self-test run that made the record, measured by the server as
// ageSeconds when it answered. The staleness flag is computed from the same instant in the same answer, so the two cannot differ.
// The block takes no second clock: not checkedAt, not the browser time. An answer without a usable ageSeconds (absent, null, not a
// finite number, negative) has no age: no sentence below then says "ago" or a number, the time is called unknown.
var hasAge = function(d) {
  return typeof d.ageSeconds === 'number' && isFinite(d.ageSeconds) && d.ageSeconds >= 0;
};

// The block for one answer of GET api/hash-cost, first match wins:
// {warn, head: [text], list: [{user, cost, note}], tail: [text]}. Every string is text, bound as text.
export var hashBlockFor = function(d, role) {
  var applier = d.applier && typeof d.applier === 'object' ? d.applier : {};
  var failing = applier.state === 'failing';
  var below = Array.isArray(d.below) ? d.below : [];
  var list = below.map(function(b) {
    return { user: String(b && b.user), cost: b && b.cost, note: b && b.rehashFailed ? 're-hash failed at login' : '' };
  });
  var out = { warn: false, head: [], list: [], tail: [] };
  var known = hasAge(d);
  var age = known ? ageSpan(d.ageSeconds) : '';
  if (failing) {
    var since = applier.since ? new Date(applier.since) : null;
    var sinceText = since && !isNaN(since.getTime()) ? formatLocal(since, false) : 'an unknown time';
    out.warn = true;
    out.head.push('The password re-hash is failing since ' + sinceText + '. Hashes waiting to be raised stay below bcrypt cost 12. Run the self-test for the reason.');
  }
  if (d.state === 'fail') {
    out.warn = true;
    out.head.push('The last password hash check failed (' + (known ? age + ' ago' : 'at an unknown time') + '): ' + (d.detail || ''));
    out.list = list;
    return out;
  }
  if (d.state === 'never') {
    if (d.scheduled === false) {
      out.warn = true;
      out.head.push('Password hashes are not checked: the scheduled self-test is off (OVPN_SELFTEST_ENABLED=false). Run `ovpn-admin --selftest` to see them.');
    } else {
      out.head.push('Password hashes have not been checked on this panel yet. The first check runs 10 minutes after a start.');
    }
    return out;
  }
  // an old observation says so first, and its own line then speaks of "that time"; so does one of an unknown age, which is
  // not known to be fresh
  var atThat = d.stale === true || !known;
  if (atThat) {
    out.warn = true;
    out.head.push('Password hashes were last checked ' + (known ? age + ' ago' : 'at an unknown time') + '. The result below may be out of date.');
  }
  if (d.state === 'debt') {
    out.warn = true;
    out.head.push(atThat
      ? 'At that time ' + d.belowTotal + ' of ' + d.accounts + ' accounts held a password hash below bcrypt cost 12.'
      : d.belowTotal + ' of ' + d.accounts + ' accounts hold a password hash below bcrypt cost 12 (checked ' + age + ' ago).');
    out.list = list;
    out.tail.push(role === 'slave'
      ? 'Fix it on the master.'
      : 'A hash is raised after that user\'s next successful password login. For an account that will not log in again, set a new password or delete it.');
  } else if (d.state === 'off') {
    out.head.push(atThat
      ? 'At that time password authentication was off and there was no users.db: nothing to check.'
      : 'Password authentication is off and there is no users.db: nothing to check.');
  } else if (atThat) {
    // never the all-clear sentence while the record is old or the applier is failing
    out.head.push('At that time all ' + d.accounts + ' accounts with a password held a hash of bcrypt cost 12 or more.');
  } else if (failing) {
    // a fresh observation beside a failure that is current: no "that time" (the failure line stands just above and would be
    // read as that time), the age of the check, and which of the two is current
    out.head.push('Checked ' + age + ' ago: all ' + d.accounts + ' accounts with a password held a hash of bcrypt cost 12 or more. The failure above is current; this result is not.');
  } else {
    out.head.push('All ' + d.accounts + ' accounts with a password hold a hash of bcrypt cost 12 or more (checked ' + age + ' ago).');
  }
  return out;
};

