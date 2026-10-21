export async function mountPlanPicker(host, {current = ""} = {}) {
  host.hidden = false;
  host.replaceChildren();
  const label = document.createElement("label");
  label.className = "plan-picker-label"; label.textContent = "Video plan";
  const select = document.createElement("select");
  select.id = "video-plan"; select.setAttribute("aria-label", "Choose video plan");
  label.append(select);
  const browse = document.createElement("button"); browse.type = "button"; browse.textContent = "Open file…";
  const refresh = document.createElement("button"); refresh.type = "button"; refresh.textContent = "↻"; refresh.title = "Refresh workspace video plans";
  const status = document.createElement("span"); status.id = "plan-status"; status.className = "plan-status"; status.setAttribute("role", "status");
  host.append(label, browse, refresh, status);
  let busy = false, disabled = false;
  const config = await (await fetch("/config")).json();
  const controls = () => {select.disabled = browse.disabled = refresh.disabled = disabled || busy;};
  async function list() {
    const response = await fetch("/plans"); const data = await response.json();
    if (!response.ok) throw Error(data.error || "Could not list video plans.");
    select.replaceChildren();
    const placeholder = new Option("Choose a video…", ""); select.append(placeholder);
    for (const plan of data.plans) select.append(new Option((plan.episode ? plan.episode + " · " : "") + plan.title, plan.path));
    if (current && !data.plans.some(plan => plan.path === current)) select.append(new Option(current,current));
    select.value = current;
    if (!data.plans.length) status.textContent = "Open a workspace .py file that defines PLAN.";
  }
  async function open(path) {
    if (!path || path === current) return;
    busy = true; controls(); status.textContent = "Opening video plan…";
    try {
      const response = await fetch("/plans/open", {method:"POST",
        headers:{"Content-Type":"application/json","X-Studio-Token":config.token},body:JSON.stringify({path})});
      const result = await response.json();
      if (!response.ok) throw Error(result.error || "Could not open this plan.");
      location.assign(result.url);
    } catch(error) {
      status.textContent = error.message; select.value = current;
    } finally {busy = false; controls();}
  }
  select.onchange = () => open(select.value);
  refresh.onclick = async () => {
    busy = true; controls(); status.textContent = "";
    try {await list();} catch(error) {status.textContent = error.message;} finally {busy=false;controls();}
  };
  const dialog = document.createElement("dialog");
  dialog.className = "plan-dialog";
  const form = document.createElement("form");
  const heading = document.createElement("h2"); heading.textContent = "Open a video plan";
  const help = document.createElement("p"); help.textContent = "Enter a Python plan path inside this workspace. The plan declares its scenes and uses its rendered preview.";
  const input = document.createElement("input"); input.type="text"; input.required=true; input.placeholder="plans/MyVideo.py"; input.setAttribute("aria-label","Video plan file path");
  const actions=document.createElement("div"); actions.className="dialog-actions";
  const cancel=document.createElement("button"); cancel.type="button"; cancel.textContent="Cancel"; cancel.onclick=()=>dialog.close();
  const submit=document.createElement("button"); submit.type="submit"; submit.className="primary"; submit.textContent="Open plan";
  actions.append(cancel,submit); form.append(heading,help,input,actions); dialog.append(form); document.body.append(dialog);
  browse.onclick=()=>{input.value="";dialog.showModal();input.focus();};
  form.onsubmit=event=>{event.preventDefault();dialog.close();open(input.value.trim());};
  try {await list();} catch(error) {status.textContent=error.message;}
  controls();
  return {setDisabled(value){disabled=value;controls();}};
}
