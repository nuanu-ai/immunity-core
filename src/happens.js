// "As it happens", alive while the page is open: `src/happens.rs` says what it promises.
//
// A running watcher writes view/live.js after every reading of program starts: one object of
// numbers, rule ids and fixed words, never text from an event or a rule. This loads it again
// every ten seconds, as a script because a browser refuses to fetch a local file, and redraws
// the numbers in place: the chart at the top of the page, its line through each hour's and each
// minute's count and the counts of its two ranges, the week's matches, what was lost (the
// section's line of it shown only while something was), the file events checked, and each
// rule's count, found by its id; every rule's title stays as the page wrote it. Without the
// file, with a file written before the page was made, or with scripting off, the page is as it
// was made, and says when. It also reads the count under the pointer out of the chart (`scrub`),
// and says what a technique's square is in the readout under the techniques watched.
//
// It also shows the button beside each finding's command for an agent and copies that command,
// read from the text beside the button when it is clicked: by the clipboard when the browser
// gives one, else by selecting it and copying, else it is left selected for Cmd+C.
(function () {
  "use strict";
  var buttons = document.querySelectorAll("button.copy");
  for (var i = 0; i < buttons.length; i++) buttons[i].hidden = false;
  function said(b, words) {
    b.title = words;
    b.setAttribute("aria-label", words);
  }
  function done(b) {
    b.classList.add("done");
    said(b, "Copied");
    setTimeout(function () {
      b.classList.remove("done");
      said(b, "Copy the command");
    }, 1500);
  }
  function select(el) {
    var range = document.createRange();
    range.selectNodeContents(el);
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("button.copy");
    var cmd = b && b.previousElementSibling;
    if (!cmd) return;
    function fallback() {
      select(cmd);
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (err) {}
      if (!ok) return;
      window.getSelection().removeAllRanges();
      done(b);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(cmd.textContent).then(function () {
        done(b);
      }, fallback);
    } else {
      fallback();
    }
  });
})();

(function () {
  "use strict";
  var EVERY = 10000; // milliseconds between loads
  var STALE = 60; // seconds without a new file before the page says it is not updating
  var AHEAD = 300; // seconds a time may be ahead of the clock and still be now (store::age)
  // The chart's height, and the room above its highest count and below none, in pixels, as
  // `src/happens.rs` draws it.
  var CHART_H = 78;
  var ROOM_TOP = 8;
  var ROOM_BOTTOM = 4;
  var sec = document.getElementById("as-it-happens");
  if (!sec) return;
  var latest = null;
  // When the page was made, in seconds. A file written before it holds older numbers than the
  // page's own, so it is never drawn, and the header keeps the page's words while it is fresh.
  var made = Number(sec.getAttribute("data-made"));
  var asMade = (one("said") || {}).textContent;

  function all(sel) {
    return document.querySelectorAll(sel);
  }
  function one(name) {
    return all('[data-live="' + name + '"]')[0] || null;
  }
  function num(n) {
    return Number(n).toLocaleString("en-US");
  }
  function hhmm(t) {
    return new Date(t * 1000).toISOString().slice(11, 16);
  }
  // Sets the text of every element the name is on, and gives the first.
  function set(name, text) {
    var els = all('[data-live="' + name + '"]');
    for (var i = 0; i < els.length; i++) els[i].textContent = text;
    return els[0] || null;
  }

  // Where each count is drawn, as `points` in `src/happens.rs`: across in percent, the first at
  // the left edge and the last at the right; down in pixels, the highest at the top of its room.
  function points(counts) {
    var n = counts.length;
    var top = Math.max(1, Math.max.apply(null, counts));
    var room = CHART_H - ROOM_TOP - ROOM_BOTTOM;
    return counts.map(function (c, i) {
      return [n === 1 ? 100 : (i * 100) / Math.max(1, n - 1), ROOM_TOP + (1 - c / top) * room];
    });
  }
  function joined(at) {
    return at
      .map(function (p) {
        return p[0].toFixed(2) + "," + p[1].toFixed(1);
      })
      .join(" ");
  }
  function counts(svg) {
    return (svg.getAttribute("data-counts") || "").split(" ").filter(Boolean).map(Number);
  }

  // The chart's lines, drawn again from the series the file holds, each with its counts, end and
  // step as data, and the latest count marked. A range drawn with no counts stays as it was.
  function plots(live) {
    var svgs = all("svg[data-series]");
    for (var i = 0; i < svgs.length; i++) {
      var svg = svgs[i];
      var s = live[svg.getAttribute("data-series")];
      if (!s || !s.counts || !s.counts.length) continue;
      var at = points(s.counts);
      var line = joined(at);
      var base = CHART_H - ROOM_BOTTOM;
      svg.setAttribute("data-counts", s.counts.join(" "));
      svg.setAttribute("data-ends", s.ends_at_seconds);
      svg.setAttribute("data-step", s.step);
      svg.querySelector(".line").setAttribute("points", line);
      svg.querySelector(".area").setAttribute("points", "0," + base + " " + line + " 100," + base);
      var label = svg.getAttribute("aria-label") || "";
      var most = Math.max.apply(null, s.counts);
      svg.setAttribute("aria-label", label.replace(/[0-9,]+$/, num(most)));
      var dot = svg.parentNode.querySelector(".pt:not(.at)");
      var last = at[at.length - 1];
      if (dot) {
        dot.style.left = last[0].toFixed(2) + "%";
        dot.style.top = last[1].toFixed(1) + "px";
      }
    }
  }

  // The count under the pointer: a hairline and a dot at the nearest count, and in the chart's
  // head, in place of the range's count, that count and the step it was counted in, in UTC. The
  // head keeps its height, so nothing moves.
  function scrub() {
    var shown = all(".plot");
    for (var i = 0; i < shown.length; i++) (function (plot) {
      var svg = plot.querySelector("svg[data-series]");
      var chart = plot.closest(".chart");
      var read = chart && chart.querySelector(".cx");
      if (!svg || !read) return;
      var line = plot.querySelector(".scrub");
      var dot = plot.querySelector(".pt.at");
      function move(e) {
        var c = counts(svg);
        var n = c.length;
        if (!n) return;
        var r = plot.getBoundingClientRect();
        var f = r.width ? (e.clientX - r.left) / r.width : 1;
        var k = Math.max(0, Math.min(n - 1, Math.round(f * (n - 1))));
        var at = points(c)[k];
        line.style.left = dot.style.left = at[0].toFixed(2) + "%";
        dot.style.top = at[1].toFixed(1) + "px";
        line.hidden = dot.hidden = false;
        var step = Number(svg.getAttribute("data-step"));
        var end = Number(svg.getAttribute("data-ends")) - (n - 1 - k) * step;
        read.firstChild.textContent = num(c[k]);
        read.lastChild.textContent =
          (c[k] === 1 ? " program start · " : " program starts · ") +
          hhmm(end - step) + "–" + hhmm(end) + " UTC";
        chart.setAttribute("data-scrub", "yes");
      }
      function leave() {
        line.hidden = dot.hidden = true;
        chart.setAttribute("data-scrub", "no");
      }
      plot.addEventListener("pointermove", move);
      plot.addEventListener("pointerdown", move);
      plot.addEventListener("pointerleave", leave);
    })(shown[i]);
  }

  // What the header says: how fresh the numbers are, or that nothing updates them.
  function said(live, now) {
    var age = live ? now - live.written_at_seconds : NaN;
    if (age < -AHEAD) return "updated at a time ahead of this Mac's clock";
    if (!(age <= STALE)) return "not updating: no watcher is running";
    if (!(live.written_at_seconds >= made)) return asMade;
    var s = Math.max(0, Math.round(age));
    var behind = live.behind ? ", " + live.behind : "";
    return "updated " + s + (s === 1 ? " second ago" : " seconds ago") + behind;
  }

  function rules(week, behind) {
    var id;
    var sum = 0;
    for (id in week) sum += week[id];
    set("week", num(sum));
    var made = (sec.getAttribute("data-matched") || "").split(" ");
    var known = {};
    for (var k = 0; k < made.length; k++) known[made[k]] = true;
    var rows = all("[data-rule]");
    for (var i = 0; i < rows.length; i++) {
      var n = week[rows[i].getAttribute("data-rule")] || 0;
      var count = rows[i].querySelector(".rc");
      if (count) count.textContent = num(n);
    }
    var more = 0;
    for (id in week) if (week[id] > 0 && !known[id]) more++;
    var line = set(
      "more",
      more
        ? (more === 1 ? "1 more rule" : num(more) + " more rules") +
            " matched since the page was made; open it again from the app to see " +
            (more === 1 ? "it." : "them.")
        : ""
    );
    if (line) line.hidden = !more;
    // No rule matched is said only of a log read to its end.
    var none = one("none");
    if (none) none.hidden = more > 0 || !!behind;
  }

  function draw(live) {
    var moved = live.state !== sec.getAttribute("data-state");
    var note = set(
      "moved",
      moved
        ? "Program starts are " + live.state_words +
            " now. The rest of this section is as the page was made; open it again from the app."
        : ""
    );
    if (note) note.hidden = !moved;
    sec.setAttribute("data-moved", moved ? "yes" : "no");
    if (moved || live.state !== "running") return;
    set("last_day", num(live.last_day));
    set("last_hour", num(live.last_hour));
    plots(live);
    var charts = all(".chart[data-lost]");
    for (var c = 0; c < charts.length; c++)
      charts[c].setAttribute("data-lost", live.lost === "0" ? "no" : "yes");
    var lost = one("lost");
    if (lost && lost.textContent !== live.lost) {
      set("lost", live.lost);
      var notes = all('[data-live="lost-note"]');
      var shorts = live.caveats.map(function (c) {
        return c.short;
      });
      for (var i = 0; i < notes.length; i++) {
        notes[i].textContent = i === 0 ? shorts.join(" · ") : "";
        notes[i].hidden = i > 0;
      }
    }
    // The line of what was lost shows only while something was.
    var lostline = one("lostline");
    if (lostline) lostline.hidden = live.lost === "0";
    var files = live.file_events_last_day;
    if (typeof files === "number")
      set(
        "files",
        num(files) + (files === 1 ? " file event" : " file events") + " checked in the last day"
      );
    rules(live.matches_last_week || {}, live.behind);
  }

  function tell() {
    set("said", said(latest, Date.now() / 1000));
  }

  function load() {
    var s = document.createElement("script");
    s.src = "view/live.js?" + Date.now();
    s.onload = s.onerror = function () {
      s.remove();
      if (window.immunityLive) {
        latest = window.immunityLive;
        window.immunityLive = undefined;
        if (latest.written_at_seconds >= made) draw(latest);
      }
      tell();
    };
    document.head.appendChild(s);
  }

  scrub();
  load();
  setInterval(load, EVERY);
  setInterval(tell, 1000);
})();

// "Attack techniques watched" (src/pages/techniques.rs): the readout under the grid. While a
// square is pointed at or has the keyboard's focus it says what the square says: the
// technique's id, name and tactics, its state and whose rules watch it, and MITRE's first
// sentence of what it is, each set as text. A click or Enter keeps it; a second click or Escape
// lets it go. Every square of the technique is marked while it is shown. A square's title, which
// says the same with the script off, becomes its accessible name and is taken off, so the
// browser draws no second tooltip. The grid is one tab stop, and the arrow keys move along it.
(function () {
  "use strict";
  var sec = document.getElementById("techniques");
  var grid = sec && sec.querySelector(".tqg");
  var box = sec && sec.querySelector(".tqr");
  var squares = grid ? grid.querySelectorAll(".tq[data-t]") : [];
  if (!box || !squares.length) return;
  var lines = box.querySelectorAll("[data-r]");
  var kept = box.querySelector(".tqp");
  var rest = [];
  for (var i = 0; i < lines.length; i++) rest.push(lines[i].textContent);
  rest[1] = "Point at a square or focus it to read it here; a click or Enter keeps it.";
  lines[1].textContent = rest[1];
  // A square's title, its name once the title is off, and the tactics of every technique, named
  // by the rows its squares are in.
  var says = [];
  var tactics = Object.create(null);
  for (i = 0; i < squares.length; i++) {
    var sq = squares[i];
    var t = at(sq, "data-t");
    says.push(at(sq, "title"));
    sq.setAttribute("aria-label", says[i]);
    sq.removeAttribute("title");
    sq.tabIndex = i ? -1 : 0;
    var row = sq.closest(".tqt");
    var tactic = row && row.querySelector(".tqn");
    (tactics[t] = tactics[t] || []).push(tactic ? tactic.textContent : "");
  }
  var shown = null;
  var pinned = false;

  function at(sq, name) {
    return sq.getAttribute(name) || "";
  }
  function mark(sq, on) {
    var t = at(sq, "data-t");
    for (var k = 0; k < squares.length; k++)
      if (at(squares[k], "data-t") === t) squares[k].classList.toggle("lit", on);
  }
  function show(sq) {
    if (shown) mark(shown, false);
    shown = sq;
    mark(sq, true);
    box.setAttribute("data-shown", "yes");
    // The title is "<id> <name>: <state> · <whose rules>".
    var named = at(sq, "data-t") + " " + at(sq, "data-n");
    lines[0].textContent = named + " · " + tactics[at(sq, "data-t")].join(", ");
    lines[1].textContent = says[Array.prototype.indexOf.call(squares, sq)].slice(named.length + 2);
    lines[2].textContent = at(sq, "data-d");
  }
  function clear() {
    if (shown) mark(shown, false);
    shown = null;
    box.setAttribute("data-shown", "no");
    for (var k = 0; k < lines.length; k++) lines[k].textContent = rest[k];
  }
  function keep(on) {
    pinned = on;
    box.setAttribute("data-kept", on ? "yes" : "no");
    if (kept) kept.hidden = !on;
  }
  function toggle(sq) {
    if (pinned && shown && at(shown, "data-t") === at(sq, "data-t")) return keep(false);
    show(sq);
    keep(true);
  }
  function square(e) {
    var t = e.target;
    return t && t.matches && t.matches(".tq[data-t]") ? t : null;
  }
  grid.addEventListener("pointerover", function (e) {
    var sq = square(e);
    if (sq && !pinned) show(sq);
  });
  grid.addEventListener("pointerleave", function () {
    if (!pinned) clear();
  });
  grid.addEventListener("click", function (e) {
    var sq = square(e);
    if (sq) toggle(sq);
  });
  grid.addEventListener("focusin", function (e) {
    var sq = square(e);
    if (sq && !pinned) show(sq);
  });
  grid.addEventListener("focusout", function () {
    if (!pinned) clear();
  });
  grid.addEventListener("keydown", function (e) {
    var sq = square(e);
    if (!sq) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      return toggle(sq);
    }
    var step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    var next = step && squares[Array.prototype.indexOf.call(squares, sq) + step];
    if (!next) return;
    e.preventDefault();
    sq.tabIndex = -1;
    next.tabIndex = 0;
    next.focus();
  });
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape" || !pinned) return;
    keep(false);
    clear();
  });
})();
