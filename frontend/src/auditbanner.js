// The connection-events banner of the Users view: the pure builder of its texts, and the one line for a reload that failed.
// main.js imports from here; node --test frontend/src/auditbanner.test.mjs tests it without a browser, as hashblock.test.mjs does
// for the password hash block (hashblock.js is not edited).
//
// The answer of GET api/audit-append is {state: 'ok'|'failing'|'unproven'|'blind', age, reason, fix, ...}. The banner is absent
// while the state is 'ok'. Every string is text, bound as text: the page puts `strong` inside <strong> and `rest` after it.
// The texts are word for word as the design has them; the age is the route's own wording ('under a minute', '3 min'), the same as
// the self-test line and the Telegram message give for one record.

export var AUDIT_STATES = ['ok', 'failing', 'unproven', 'blind'];

// The banner for the last answer of the route and why the last load failed ('' when it did not), or null for no banner.
// {kind: 'error'|'warn', strong, rest}: ov-banner-error for 'failing', ov-banner-warn for the other three texts.
//
//   no answer yet, the request failed   -> the text for a route that did not answer (only then; with an earlier answer
//                                          that answer stays on screen and auditErrorLine says so)
//   no answer yet, no error             -> nothing (the first load is on its way)
export var auditBannerFor = function(d, error) {
  if (!d || typeof d !== 'object') {
    if (error) {
      return {
        kind: 'warn',
        strong: 'Could not check whether connection events are being recorded',
        rest: ' (' + error + '). Last login and login history may be out of date.'
      };
    }
    return null;
  }
  var age = typeof d.age === 'string' && d.age !== '' ? d.age : 'an unknown time';
  var reason = String(d.reason === undefined || d.reason === null ? '' : d.reason);
  var fix = String(d.fix === undefined || d.fix === null ? '' : d.fix);
  if (d.state === 'failing') {
    return {
      kind: 'error',
      strong: 'The connection hooks could not append to their event file when tested ' + age + ' ago',
      rest: ' (' + reason + '). While that lasts, new logins are not recorded: last login and login history may be empty or out of date. Fix: ' + fix + '.'
    };
  }
  if (d.state === 'unproven') {
    return {
      kind: 'warn',
      strong: 'It is not proven that connection events are being recorded: the write test did not pass ' + age + ' ago',
      rest: ' (' + reason + '). Last login and login history may be out of date. Fix: ' + fix + '.'
    };
  }
  if (d.state === 'blind') {
    return {
      kind: 'warn',
      strong: 'It is not proven that connection events are being recorded:',
      rest: ' ' + reason + '. Last login and login history may be out of date. Fix: ' + fix + '.'
    };
  }
  return null; // 'ok'
};

// The one line for a reload that failed while an earlier answer is on screen: the earlier answer stays, and this line says that
// what the banner says about the events is from an earlier check. '' when the last load did not fail.
export var auditErrorLine = function(error) {
  if (!error) {
    return '';
  }
  return 'Could not check again whether connection events are being recorded (' + error + '). What this banner says about that is from an earlier check.';
};
