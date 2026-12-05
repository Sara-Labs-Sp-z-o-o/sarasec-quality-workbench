// Synthetic fixtures for semgrep --test.
const child_process = require("child_process");

function positives(user, el) {
  // ruleid: sarasec-js-eval-dynamic
  eval(user);
  // ruleid: sarasec-js-child-process-exec-dynamic
  child_process.exec("ls " + user);
  // ruleid: sarasec-js-inner-html-dynamic
  el.innerHTML = user;
}

function negatives(user, el) {
  // ok: sarasec-js-eval-dynamic
  eval("1 + 1");
  // ok: sarasec-js-child-process-exec-dynamic
  child_process.exec("ls -l");
  // ok: sarasec-js-inner-html-dynamic
  el.innerHTML = "<b>fixed</b>";
}
