// "As it happens", alive while the page is open: `src/happens.rs` says what it promises.
//
// A running watcher writes view/live.js after every reading of events: one object of
// numbers, rule ids and fixed words, never text from an event or a rule. This loads it again
// every ten seconds, as a script because a browser refuses to fetch a local file, and redraws
// the numbers in place: the chart at the top of the page, its line through each hour's and each
// minute's count and the counts of its two ranges, the week's matches, what was lost (the
// section's line of it shown only while something was), the file events checked, and each
// rule's count, found by its id; every rule's title stays as the page wrote it. Without the
// file, with a file written before the page was made, or with scripting off, the page is as it
// was made, and says when. It also reads the count under the pointer out of the chart (`scrub`),
// and shows a technique's pre-rendered detail panel when its square is selected.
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
  var drawn = made; // when the numbers shown are from: the page's own until a file is drawn
  // What the file's numbers mean in this build. A watcher of another build may count other
  // things under the same names, so its file is never drawn.
  var shape = Number(sec.getAttribute("data-shape"));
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
          (c[k] === 1 ? " event · " : " events · ") +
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

  // What the header says: how fresh the numbers are, or when they are from.
  function said(live, now) {
    var age = live ? now - live.written_at_seconds : NaN;
    if (age < -AHEAD) return "updated at a time ahead of this Mac's clock";
    // Old numbers do not say why: the Mac slept, a check holds the store, or no watcher runs.
    if (!live) return "not updating: no numbers from a watcher yet";
    if (!(age <= STALE)) {
      var from = new Date(drawn * 1000).toISOString();
      return (
        "not updating: the latest numbers are from " +
        from.slice(0, 10) + " " + from.slice(11, 16) + " UTC"
      );
    }
    if (live.shape !== shape)
      return "not updating: the watcher is of another version of Immunity Core";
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
        ? "Events are " + live.state_words +
            " now. The rest of this section is as the page was made; open it again from the app."
        : ""
    );
    if (note) note.hidden = !moved;
    sec.setAttribute("data-moved", moved ? "yes" : "no");
    if (moved || live.state !== "running") return;
    drawn = live.written_at_seconds;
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
        if (latest.written_at_seconds >= made && latest.shape === shape) draw(latest);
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

// "Attack techniques watched" (src/pages/techniques.rs): selecting a square rings it, gives its
// squares in other tactics a thin ring, and shows its hidden detail panel beside the grid.
// Clicking the selected square or pressing Escape returns to the first panel. Pointing at a
// square or moving keyboard focus marks nothing and changes nothing in the panel; every square
// keeps its title as its tooltip. Clicking an alert square selects it like any other, and the
// way to its finding is the link in its panel. The grid is one tab stop, and the arrow keys move
// along it.
(function () {
  "use strict";
  var sec = document.getElementById("techniques");
  var grid = sec && sec.querySelector(".tqg");
  var panel = sec && sec.querySelector(".tqp");
  var intro = panel && panel.querySelector(".tpi");
  var squares = grid ? grid.querySelectorAll(".tq[data-t]") : [];
  if (!intro || !squares.length) return;
  var hint = intro.querySelector(".hint");
  if (hint) hint.hidden = false;
  var details = panel.querySelectorAll(".tpd[data-p]");
  var byTech = Object.create(null);
  for (var i = 0; i < details.length; i++) {
    byTech[details[i].getAttribute("data-p")] = details[i];
  }
  for (i = 0; i < squares.length; i++) {
    squares[i].tabIndex = i ? -1 : 0;
  }
  var picked = null;
  var shown = intro;

  function square(e) {
    var t = e.target;
    return t && t.matches && t.matches(".tq[data-t]") ? t : null;
  }
  function focusTo(sq) {
    for (var k = 0; k < squares.length; k++) {
      squares[k].tabIndex = squares[k] === sq ? 0 : -1;
    }
  }
  function select(sq) {
    var next = sq && sq !== picked ? sq : null;
    var tech = next ? next.getAttribute("data-t") : null;
    var target = (tech && byTech[tech]) || intro;
    if (shown !== target) {
      shown.hidden = true;
      target.hidden = false;
      var body = target.querySelector && target.querySelector(".tpb");
      if (body) body.scrollTop = 0;
      shown = target;
    }
    picked = next;
    for (var k = 0; k < squares.length; k++) {
      var s = squares[k];
      var isPicked = s === picked;
      var isTwin = !!tech && !isPicked && s.getAttribute("data-t") === tech;
      s.classList.toggle("lit", isPicked);
      s.classList.toggle("twin", isTwin);
    }
  }
  grid.addEventListener("click", function (e) {
    var sq = square(e);
    if (!sq) return;
    e.preventDefault();
    focusTo(sq);
    select(sq);
  });
  grid.addEventListener("keydown", function (e) {
    var sq = square(e);
    if (!sq) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      select(sq);
      return;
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
    if (e.key === "Escape" && picked) select(null);
  });
})();
