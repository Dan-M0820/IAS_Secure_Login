// Live password-strength meter. Mirrors security.check_password_strength (server is still the authority).
(function () {
  var form = document.querySelector("form[data-strength]");
  if (!form) return;
  var common = JSON.parse(form.getAttribute("data-common"));
  var minLen = parseInt(form.getAttribute("data-minlen"), 10);
  var pw = form.querySelector("#password"), user = form.querySelector("#username"), email = form.querySelector("#email");
  var bar = document.getElementById("meter-bar"), label = document.getElementById("strength-label");
  var rules = document.querySelectorAll(".rules li"), problemsEl = document.getElementById("problems");
  var LABELS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"];

  function hasSeq(p, n) {
    p = p.toLowerCase();
    for (var i = 0; i + n <= p.length; i++) {
      var up = true, down = true;
      for (var j = 0; j < n - 1; j++) {
        var d = p.charCodeAt(i + j + 1) - p.charCodeAt(i + j);
        if (d !== 1) up = false; if (d !== -1) down = false;
      }
      if (up || down) return true;
    }
    return false;
  }
  function analyse(p) {
    var t = [p.length >= minLen, /[A-Z]/.test(p), /[a-z]/.test(p), /\d/.test(p), /[^A-Za-z0-9]/.test(p)];
    var pool = (t[2] ? 26 : 0) + (t[1] ? 26 : 0) + (t[3] ? 10 : 0) + (t[4] ? 33 : 0);
    var ent = pool ? p.length * Math.log2(pool) : 0, problems = [], low = p.toLowerCase();
    if (common.indexOf(low) >= 0) { problems.push("This is a very common password."); ent = Math.min(ent, 10); }
    var u = user ? user.value.trim().toLowerCase() : "";
    var m = email ? email.value.split("@")[0].trim().toLowerCase() : "";
    if ((u.length >= 3 && low.indexOf(u) >= 0) || (m.length >= 3 && low.indexOf(m) >= 0)) {
      problems.push("Do not include your username or email name."); ent *= 0.5;
    }
    if (/(.)\1{2,}/.test(p)) { problems.push("Avoid repeating the same character 3+ times."); ent *= 0.7; }
    if (hasSeq(p, 4)) { problems.push("Avoid sequences like 'abcd' or '1234'."); ent *= 0.7; }
    var s = ent < 28 ? 0 : ent < 45 ? 1 : ent < 60 ? 2 : ent < 80 ? 3 : 4;
    if (!p) s = 0;
    if (!t.every(Boolean)) s = Math.min(s, 2);
    if (problems.length) s = Math.min(s, 1);
    return { t: t, s: s, ent: Math.round(ent * 10) / 10, problems: problems };
  }
  function update() {
    var r = analyse(pw.value);
    rules.forEach(function (li, i) { li.classList.toggle("pass", r.t[i]); });
    bar.style.width = pw.value ? ((r.s + 1) * 20) + "%" : "0";
    bar.className = "s" + r.s;
    label.textContent = pw.value ? "Strength: " + LABELS[r.s] + " (" + r.ent + " bits)" : "Strength: -";
    problemsEl.textContent = pw.value ? r.problems.join(" ") : "";
  }
  [pw, user, email].forEach(function (el) { if (el) el.addEventListener("input", update); });
  var show = document.getElementById("show-pw");
  if (show) show.addEventListener("change", function () {
    form.querySelectorAll("input[type=password],input[data-pw]").forEach(function (i) {
      i.type = show.checked ? "text" : "password"; i.setAttribute("data-pw", "1");
    });
  });
  update();
})();
