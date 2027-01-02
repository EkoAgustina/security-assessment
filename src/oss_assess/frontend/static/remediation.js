(() => {
  "use strict";
  const root = document.getElementById("local-review");
  if (!root) return;
  const url = "/remediation/" + document.getElementById("assessment-root").dataset.assessmentId;
  const status = document.getElementById("local-status");
  const body = document.getElementById("local-content");
  let data, tab = "Overview", filter = "", busy = false;
  function node(parent, tag, text, className) {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = text;
    if (className) el.className = className;
    parent.append(el);
    return el;
  }
  function button(parent, label, handler) {
    const el = node(parent, "button", label, "btn btn-secondary");
    el.type = "button";
    el.addEventListener("click", handler);
    return el;
  }
  function error(message) {
    status.textContent = message;
    status.focus();
  }
  status.tabIndex = -1;
  async function json(path, options) {
    const response = await fetch(url + path, options);
    if (response.status === 404) throw Error("No private snapshot in this session. Start a new scan with snapshot retention enabled.");
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      const code = detail.error || response.status;
      throw Error("Action blocked (" + code + "). Refresh this review and check the snapshot, permissions and offline prerequisites.");
    }
    return response.json();
  }
  async function update(action, patch, receipt) {
    if (busy) return;
    busy = true;
    status.textContent = "Loading local review…";
    try {
      const headers = {"X-CSRF-Token": root.dataset.token};
      if (patch) {
        headers["X-Patch"] = patch.id;
        headers["X-Receipt"] = receipt;
      }
      if (["export", "copy"].includes(action)) {
        const residual = data.rows.filter(r => r.status !== "VERIFIED").length;
        const warning = residual ? "Partial remediation. " + residual + " unresolved Critical/High findings. " : "";
        if (!confirm(warning + "Confirm the reviewed selection and accept residual risks?")) {
          render();
          return;
        }
        headers["X-Confirm"] = "accept-residual-risk";
      }
      data = action ? await json("/" + data.version + "/" + action, {method:"POST", headers}) : await json("");
      body.replaceChildren();
      if (data.state === "DELETED") {
        status.textContent = "Private workspace deleted. The original report is unchanged.";
        return;
      }
      if (action === "plan") tab = data.patches.length ? "Files Changed" : "Remaining";
      if (action === "validate") tab = "Validation";
      render();
      if (data.state === "RUNNING") setTimeout(() => update(), 1500);
    } catch (e) {
      error(e.message);
    } finally {
      busy = false;
    }
  }
  function diffLines(target, text, split) {
    target.replaceChildren();
    const table = node(target, "table", undefined, "rem-diff");
    let old = 0, next = 0, pending = [];
    function row(a,b,left,right,kind) {
      const tr = node(table,"tr",undefined,kind);
      for (const value of (split ? [a,left,b,right] : [a,b,left || right])) node(tr,"td",value);
    }
    for (const line of text.split("\n").slice(2)) {
      const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
      if (hunk) {
        old = Number(hunk[1]); next = Number(hunk[2]);
        row("","",line,"","hunk");
      } else if (line.startsWith("-")) {
        if (split) pending.push([old++,line]);
        else row(old++,"",line,"","removed");
      } else if (line.startsWith("+")) {
        const [number,previous] = pending.shift() || ["",""];
        row(number,next++,previous,line,"added");
      } else if (line.startsWith(" ")) row(old++,next++,line,line,"context");
    }
  }
  async function openDiff(patch) {
    const revision = data.version;
    try {
      const file = await json("/diff/" + patch.id);
      if (file.version !== revision || revision !== data.version) throw Error("Stale revision. Refresh review.");
      const panel = document.getElementById("rem-panel");
      panel.replaceChildren();
      node(panel,"h3",patch.path + " · " + patch.review).tabIndex = -1;
      node(panel,"p",patch.fixer + " · " + patch.impact);
      node(panel,"p","Atomic file patch · Findings " + patch.occurrences.map(i => "#" + (i+1)).join(", "));
      const controls = node(panel,"div",undefined,"rem-buttons");
      const area = node(panel,"div",undefined,"rem-scroll");
      area.tabIndex = 0;
      for (const mode of ["Unified","Side by side"]) button(controls,mode,() => diffLines(area,file.diff,mode !== "Unified"));
      button(controls,"Toggle context",() => area.classList.toggle("compact"));
      diffLines(area,file.diff,false);
      const review = node(panel,"div",undefined,"rem-buttons");
      if (data.state !== "RUNNING") for (const label of ["Approve","Reject","Undo"]) {
        button(review,label,() => update(label.toLowerCase(),patch,file.receipt));
      }
      button(review,"All files",render);
      panel.querySelector("h3").focus();
    } catch(e) { error(e.message); }
  }
  function render() {
    body.replaceChildren();
    const c = data.counts;
    const approved = data.patches.filter(p => p.review === "APPROVED").length;
    status.textContent = data.state + " · Revision " + data.version;
    if (data.state === "READY") {
      button(body,"Plan local fixes",() => update("plan"));
    } else {
      if (data.state==="UNAVAILABLE") node(body,"p","No usable snapshot. Start a new scan with private retention enabled.");
      node(body,"p",[c.total + " targeted", (c.PROPOSED || 0) + " proposed", (c.VERIFIED || 0) + " verified", (c.SKIPPED || 0) + " SKIPPED", (c.FAILED || 0) + " failed"].join(" · "));
      const nav = node(body,"div",undefined,"rem-buttons");
      const panel = node(body,"div");
      panel.id = "rem-panel";
      panel.tabIndex = -1;
      for (const name of ["Overview","Files Changed","Fixed","Remaining","Skipped","Validation","Activity"]) {
        const btn = button(nav,name,() => {tab=name; filter=""; render(); document.getElementById("rem-panel").focus();});
        btn.setAttribute("aria-pressed",String(name===tab));
      }
      if (tab === "Overview") {
        node(panel,"p",data.repo + " · " + (data.head || "No snapshot") + " · " + (data.usage || "unspecified"));
        node(panel,"p",data.patches.length + " file patches · " + approved + " approved · Original risk score " + data.baseline_score);
        for (const severity of ["CRITICAL","HIGH"]) node(panel,"p",severity + " (original) " + data.rows.filter(r => r.original===severity).length);
      } else if (tab === "Files Changed") {
        if (!data.patches.length) node(panel,"p","No safe changes proposed. See Remaining.");
        const filterFile=node(panel,"input");
        filterFile.placeholder="Filter files, severity or scanner";
        filterFile.setAttribute("aria-label",filterFile.placeholder);
        const shown=[];
        filterFile.oninput=()=>{ for (const [el,term] of shown) el.hidden=!term.includes(filterFile.value.toLowerCase()); };
        for (const p of data.patches) {
          const details = node(panel,"div",undefined,"rem-file");
          const rows=data.rows.filter(r=>r.patch===p.id);
          const severity=[...new Set(rows.map(r=>r.original))].join(", ");
          shown.push([details,(p.path+" "+severity+" "+rows.map(r=>r.scanner).join(" ")).toLowerCase()]);
          node(details,"strong",severity+" · ");
          button(details,"Review diff · " + p.path,() => openDiff(p));
          node(details,"p","+" + p.additions + " −" + p.deletions + " · " + p.fixer + " · " + p.review + " · " + p.occurrences.length + " findings");
        }
      } else if (tab === "Activity") {
        for (const event of data.events) node(panel,"p",new Date(event.at*1000).toLocaleString() + " · r" + event.version + " " + event.action);
      } else if (tab === "Validation") {
        node(panel,"p","Static checks only. The original score and policy remain in force.");
        if (data.validation) {
          for (const [k,v] of Object.entries(data.validation)) node(panel,"p",k + " · " + (Array.isArray(v) ? v.join(", ") : String(v)));
        } else node(panel,"p","No current validation.");
      } else {
        if (tab==="Fixed") node(panel,"p","Verified by static rescan only.");
        const input=node(panel,"input");
        input.placeholder="Filter severity, scanner, file or reason";
        input.setAttribute("aria-label",input.placeholder);
        input.value=filter;
        const list=node(panel,"div");
        const fill = () => {
          list.replaceChildren();
          const rows=data.rows.filter(r => (tab==="Fixed" ? r.status==="VERIFIED" : tab==="Skipped" ? r.status==="SKIPPED" : r.status!=="VERIFIED") && Object.values(r).join(" ").toLowerCase().includes(filter.toLowerCase()));
          let at=0;
          function more() {
            for (const r of rows.slice(at,at+50)) {
              const block=node(list,"article",undefined,"rem-file");
              node(block,"strong","#"+(r.occurrence+1)+" · "+r.original+" → "+r.effective+" · "+r.status+" · "+r.scanner+" / "+r.rule);
              node(block,"p",r.path+(r.line ? ":"+r.line : "")+" · "+r.context);
              if (r.skip_reason_code) node(block,"p",r.skip_reason_code+" · "+r.next_action);
              const source = node(block,"a","Original finding");
              source.href = "#finding-" + r.occurrence;
              if (r.error) node(block,"p",r.error);
              if (r.patch) button(block,"Review diff",()=>openDiff(data.patches.find(p=>p.id===r.patch)));
            }
            at+=50;
            if (at<rows.length) {
              const next=button(list,"Show more",()=>{ next.remove(); more(); });
            }
          }
          node(list,"p",rows.length+" findings");
          more();
        };
        input.oninput=()=>{ filter=input.value; fill(); };
        fill();
      }
    }
    const actions=node(body,"div",undefined,"rem-buttons");
    if (data.state === "RUNNING") button(actions,"Cancel",()=>update("cancel"));
    else {
      if (approved && data.validation_available) button(actions,"Validate selection",()=>update("validate"));
      if (data.state==="VALIDATED") {
        if (c.total !== c.VERIFIED) node(body,"strong","Partial remediation. Remaining by original severity · " + ["CRITICAL","HIGH"].map(s=>s+" "+data.rows.filter(r=>r.original===s && r.status!=="VERIFIED").length).join(" · "));
        button(actions,"Export reviewed patch",()=>update("export"));
        button(actions,"Create patched local copy",()=>update("copy"));
      }
      if (data.publication && data.publication!=="NOT_EXPORTED") node(body,"p",data.publication+" · "+data.destination);
      if (!["READY","UNAVAILABLE"].includes(data.state)) button(actions,"Replan",()=>{ if(confirm("Discard current review decisions?")) update("plan"); });
      if (data.version) button(actions,"Delete workspace",()=>{ if(confirm("Delete this private snapshot and local outputs?")) update("delete"); });
    }
    button(actions,"Refresh review",()=>update());
  }
  update();
})();
