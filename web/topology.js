/* Local live topology editor; never writes operational device fields. */
(() => {
  const clone=v=>structuredClone(v), cp=(tag,text)=>{const e=document.createElement(tag);if(text!=null)e.textContent=text;return e;};
  const W=.18,H=.12, key=(a,b,h=H)=>Math.abs(a[0]-b[0])<W-.00001&&Math.abs(a[1]-b[1])<h-.00001;
  const within=([x,y],h=H)=>x>=0&&x<=1-W&&y>=0&&y<=1-h;
  const slots=Array.from({length:35},(_,i)=>[(i%5)*.2,Math.floor(i/5)*.14]);
  let draft,original,mode="",area="",selection=new Set(),history=[],grid=false,multiple=false,message="",refresh,saving=false;
  const stateLabels={ok:"정상",warn:"주의",crit:"장애",unknown:"확인 불가",pending:"대기",excluded:"제외"};
  const deviceLevel=(device,statusFor)=>device.enabled===false?"excluded":statusFor?.(device.id)||"pending";
  function updateState(card,device,statusFor) {
    const level=deviceLevel(device,statusFor);
    card.dataset.level=level;
    card.querySelector(".net-top-status").textContent=stateLabels[level]||stateLabels.unknown;
  }
  function move(pos, ids, anchor, next, snap,h=H) {
    if(snap)next=next.map((v,i)=>Math.round(v/[.2,h*7/6][i])*[.2,h*7/6][i]);
    const delta=next.map((v,i)=>v-pos[anchor][i]), result=clone(pos);
    for(const id of ids)result[id]=pos[id].map((v,i)=>+(v+delta[i]).toFixed(8));
    const stationary=Object.keys(pos).filter(id=>!ids.includes(id));
    if(ids.length===1&&snap){const overlaps=stationary.filter(id=>key(result[anchor],pos[id],h));if(overlaps.length===1)result[overlaps[0]]=pos[anchor];}
    const entries=Object.values(result);
    if(entries.some(p=>!within(p,h))||entries.some((p,i)=>entries.slice(i+1).some(q=>key(p,q,h))))return null;
    return result;
  }
  function groupOptions(t) {
    const areas=new Map(t.areas.map(a=>[a.id,a.name]));
    return t.groups.map(g=>[g.id,(areas.get(g.area)||"미분류")+" / "+g.name]);
  }
  const hasChanges=()=>!!mode && JSON.stringify(draft)!==JSON.stringify(original);
  const pendingText=()=>hasChanges()?"아직 저장되지 않은 구성도 변경이 있습니다.":"";
  window.NetcheckTopology={move,groupOptions,hasChanges,isSaving:()=>saving,editDevice(id){
    if(!refresh||saving)return;
    const [el,cfg]=refresh.args;
    if(mode==="layout"){
      message="배치 편집 중입니다. 배치를 저장하거나 취소한 뒤 소속을 편집하세요.";
    }else{
      if(!mode){
        mode="groups";draft=clone(cfg.topology);original=clone(cfg.topology);
        selection.clear();history=[];message="";
      }
      const group=draft.groups.find(g=>g.id===draft.membership[id]);
      area=group?.area||"unclassified";
    }
    const args=refresh.args;refresh=null;el.replaceChildren();window.NetcheckTopology.paint(...args);
    const target=[...el.querySelectorAll("[data-membership]")].find(e=>e.dataset.membership===id);
    target?.focus({preventScroll:true});
    (target||el.querySelector('[role="status"]')||el).scrollIntoView({block:"center"});
  },paint(el,cfg,devices,save,open,showLegacy,network,statusFor,runId) {
    if(!cfg?.topology)return false;
    const args=[el,cfg,devices,save,open,showLegacy,network,statusFor,runId];
    if(mode&&el.firstChild&&refresh?.el===el){
      // Keep the editor draft and pointer capture through live result changes.
      refresh.args=args;
      const devicesById=new Map(devices.map(d=>[d.id,d]));
      for(const card of el.querySelectorAll(".net-top-canvas [data-device]")){
        const device=devicesById.get(card.dataset.device);
        if(device)updateState(card,device,statusFor);
      }
      return true;
    }
    refresh={el,args};
    const redraw=()=>{el.replaceChildren();const args=refresh.args;refresh=null;window.NetcheckTopology.paint(...args);};
    const t=mode?draft:cfg.topology;
    const groups=Object.fromEntries(t.groups.map(g=>[g.id,g]));
    const shown=t.areas.filter(a=>!a.hidden||mode==="groups");
    if(!shown.some(a=>a.id===area))area=shown[0]?.id;
    const member=d=>groups[t.membership[d.id]];
    const wasExpanded=el.querySelector('[aria-controls="topologyActions"]')?.getAttribute("aria-expanded")==="true";
    const buttons=cp("div");buttons.className="net-top-controls";el.replaceChildren(buttons);el.setAttribute("aria-busy",String(saving));
    const button=(label,f,here=buttons)=>{const b=cp("button",label);b.type="button";b.className="btn small"+(label.endsWith("저장")?" primary":"")+(label==="그룹 삭제"?" danger":"");b.disabled=saving;b.onclick=e=>{if(!saving)f(e);};here.append(b);return b;};
    const select=(pairs,value,f,here=buttons)=>{const s=cp("select");s.className="input";for(const [k,v] of pairs)s.add(new Option(v,k));s.value=value;s.disabled=saving;s.onchange=()=>{if(!saving)f(s.value);};here.append(s);return s;};
    const remember=()=>{history.push(clone(draft));if(history.length>30)history.shift();};
    const start=m=>{mode=m;draft=clone(cfg.topology);original=clone(cfg.topology);history=[];selection.clear();message="";redraw();};
    const change=f=>{if(saving)return;remember();f();redraw();};
    const switchArea=id=>{area=id;selection.clear();redraw();el.scrollLeft=0;};
    select(shown.map(a=>[a.id,a.name]),area,switchArea).setAttribute("aria-label","구성도 영역");
    const nameInputs=new Map();
    function nameError(name,peers,current){
      const n=name.trim(),folded=n.toLocaleLowerCase();
      return !n||n.length>32||peers.some(p=>p!==current&&p.name.trim().toLocaleLowerCase()===folded)
        ? "빈 이름, 32자 초과 또는 같은 단계의 중복 이름은 사용할 수 없습니다." : "";
    }
    if(!mode){
      const actions=cp("div");
      actions.id="topologyActions";
      const manage=button("구성도 관리",()=>expand(actions.hidden));
      manage.setAttribute("aria-controls",actions.id);
      function expand(visible){
        manage.setAttribute("aria-expanded",String(visible));
        actions.hidden=!visible;
      }
      expand(wasExpanded);
      buttons.append(actions);
      button("그룹·소속 편집",()=>start("groups"),actions);
      button("배치 편집",()=>start("layout"),actions);
      if(showLegacy)button("기존 회선도 보기",showLegacy,actions);
    }
    else {
      button("되돌리기",()=>{if(history.length)draft=history.pop();redraw();});
      button("취소",()=>{mode="";selection.clear();message="편집을 취소했습니다. 저장된 구성을 유지합니다.";redraw();});
      button(mode==="layout"?"배치 저장":"구성도 저장",async()=>{
        if(saving)return;
        if(mode==="groups"){
          for(const peers of [t.areas,t.groups])for(const item of peers){
            const error=nameError(item.name,peers.filter(p=>p.area===item.area),item);
            if(!error)continue;
            if(!nameInputs.has(item)){area=item.area;message=error;redraw();return;}
            status.textContent=error;
            const invalid=[...nameInputs].find(([r,inp])=>inp.dataset.changed&&r.area===item.area&&
              r.name.toLocaleLowerCase()===item.name.toLocaleLowerCase());
            const field=invalid?.[1]||nameInputs.get(item);
            field.setAttribute("aria-invalid","true");field.focus();return;
          }
        }
        // The preview is not a commit. Freeze an exact snapshot and every
        // editing control until the server confirms that snapshot.
        const submitted=clone(draft),expected=clone(original);
        saving=true;message="저장 중입니다.";redraw();
        try{
          const committed=await save(submitted,expected);
          if(!committed?.topology)throw Error("저장 결과를 확인하지 못했습니다.");
          if(refresh?.el===el){refresh.args[1]=committed;refresh.args[2]=committed.devices;}
          mode="";message="저장했습니다.";
        }catch(e){message=e.message||"저장하지 못했습니다.";}
        finally{saving=false;redraw();}
      });
    }
    const byArea=new Map(shown.map(a=>[a.id,[]]));
    for(const device of devices){
      const group=member(device);
      if(!group?.hidden)byArea.get(group?.area||"unclassified")?.push(device);
    }
    const rows=byArea.get(area)||[];
    if(mode==="groups"){
      const section=cp("div");el.append(section);
      function allowedName(name, peers, current){
        const error=nameError(name,peers,current);
        if(error){message=error;redraw();return false;}
        return true;
      }
      const row=(r,arr,isGroup)=>{
        const box=cp("div");box.className="net-top-controls";section.append(box);
        const inp=cp("input");inp.className="input";inp.value=r.name;inp.maxLength=32;inp.disabled=saving;
        inp.setAttribute("aria-label",r.name+" 이름");box.append(inp);nameInputs.set(r,inp);
        // Keep the original Save button alive from pointerdown through blur to click.
        let editing=false;
        inp.oninput=()=>{
          if(saving)return;
          if(!editing){remember();editing=true;}
          inp.dataset.changed="1";
          r.name=inp.value.trim();
          inp.removeAttribute("aria-invalid");
          message="";
          status.textContent=pendingText();
        };
        inp.onblur=()=>{
          if(!editing)return;
          editing=false;
          const labels=new Map([...t.areas.map(a=>[a.id,a.name]),...groupOptions(t)]);
          for(const opt of el.querySelectorAll("select option")){
            if(labels.has(opt.value))opt.textContent=labels.get(opt.value);
          }
          for(const d of rows){
            const card=cards[d.id];
            if(!card)continue;
            const group=member(d)?.name||"미분류";
            card.querySelector("small").textContent=group;
            card.title=[d.name,d.host,group].filter(Boolean).join(" · ");
          }
        };
        button(r.hidden?"다시 표시":"숨김",()=>{if(!isGroup&&!r.hidden&&t.areas.filter(a=>!a.hidden&&a.id!=="unclassified").length===1&&r.id!=="unclassified"){message="마지막 표시 영역은 숨길 수 없습니다.";redraw();return;}change(()=>r.hidden=!r.hidden);},box);
        const peers=arr.filter(x=>x.area===r.area);
        select(peers.map((_,i)=>[String(i),String(i+1)+"번째"]),String(peers.indexOf(r)),v=>change(()=>{const target=arr.indexOf(peers[+v]);arr.splice(arr.indexOf(r),1);arr.splice(target,0,r);}),box).setAttribute("aria-label",r.name+" 표시 순서");
        box.draggable=!saving;box.ondragstart=e=>e.dataTransfer.setData("text/plain",r.id);
        box.ondragover=e=>e.preventDefault();box.ondrop=e=>{e.preventDefault();const from=peers.find(x=>x.id===e.dataTransfer.getData("text/plain"));if(from&&from!==r)change(()=>{const at=arr.indexOf(r);arr.splice(arr.indexOf(from),1);arr.splice(at,0,from);});};
        if(isGroup){
          select(t.areas.filter(a=>a.id!=="unclassified").map(a=>[a.id,a.name]),r.area,v=>{if(allowedName(r.name,t.groups.filter(p=>p.area===v),r))change(()=>{r.area=v;});},box).setAttribute("aria-label",r.name+" 소속 영역");
          button("그룹 삭제",()=>{const ids=Object.keys(t.membership).filter(id=>t.membership[id]===r.id);if(confirm(ids.length+"대를 미분류로 옮기고 그룹만 삭제할까요?"))change(()=>{for(const id of ids)t.membership[id]=null;arr.splice(arr.indexOf(r),1);});},box);
        }
      };
      t.areas.forEach(r=>row(r,t.areas,false));t.groups.filter(r=>r.area===area).forEach(r=>row(r,t.groups,true));
      if(area!=="unclassified")button("그룹 추가",()=>{const name=prompt("새 그룹 이름");if(name!=null&&allowedName(name,t.groups.filter(g=>g.area===area),null))change(()=>t.groups.push({id:"g-"+crypto.randomUUID(),area,name:name.trim(),hidden:false}));},section);
      const memberBox=cp("div");section.append(memberBox);
      const options=[["","미분류"],...groupOptions(t)];
      devices.forEach(d=>{const label=cp("label",d.name+" ");memberBox.append(label);select(options,t.membership[d.id]||"",v=>change(()=>{t.membership[d.id]=v||null;}),label).dataset.membership=d.id;});
      button("이 화면의 기본 배치 복원",()=>change(()=>{
        const defs=["seocho","dev","backbone","unclassified"];const gs=["bb","mm","in","out","dev-bb","dev-in","dev-out","seoul-bb","taepyeong-bb"];
        const home=["seocho","seocho","seocho","seocho","dev","dev","dev","backbone","backbone"];
        const newAreas=t.areas.slice().sort((a,b)=>(defs.indexOf(a.id)+100)%100-(defs.indexOf(b.id)+100)%100);
        const newGroups=t.groups.map(g=>gs.includes(g.id)?{...g,area:home[gs.indexOf(g.id)],hidden:false}:g);
        if(newGroups.some((g,i)=>newGroups.slice(i+1).some(q=>q.area===g.area&&q.name.trim().toLowerCase()===g.name.trim().toLowerCase()))){message="이름이 겹쳐 기본값을 복원하지 않았습니다.";return;}
        t.areas=newAreas.map(a=>({...a,hidden:false}));t.groups=newGroups.sort((a,b)=>(gs.indexOf(a.id)+100)%100-(gs.indexOf(b.id)+100)%100);t.positions={};
      }),section);
    }
    const canvas=cp("div");canvas.className=mode?"net-top-canvas":"net-top-canvas viewer";el.append(canvas);
    let pageHeight=Math.max(1,Math.ceil(rows.length/35));
    let slotCount=pageHeight===1?35:Math.ceil(rows.length/5)*5;
    let cardHeight,pos;
    const stored=t.positions[area]||{};
    // Crop only unused rows in the default viewer. The canvas retains the
    // same coordinate plane; manual positions and editing use the full map.
    if(!mode&&rows.length>0&&rows.length<=35&&!Object.keys(stored).length){
      const viewport=cp("div");
      viewport.className="net-top-viewport";
      const usedHeight=slots[rows.length-1][1]+H+.02;
      viewport.style.setProperty("--used-height",String(usedHeight));
      canvas.replaceWith(viewport);
      viewport.append(canvas);
    }
    for(;;){
      cardHeight=H/pageHeight;pos={};
      for(const d of rows){const p=stored[d.id];if(p&&within(p,cardHeight)&&!Object.values(pos).some(q=>key(p,q,cardHeight)))pos[d.id]=p;}
      const manual=Object.values(pos);
      const extSlots=pageHeight===1?slots:Array.from({length:slotCount},(_,i)=>[(i%5)*.2,Math.floor(i/5)*.14/pageHeight]);
      // Grid slots never overlap one another; only accepted manual cards
      // can occupy several of them. Use the original grid if it fits.
      const free=extSlots.filter(v=>!manual.some(q=>key(v,q,cardHeight)));
      let next=0;
      for(const d of rows)if(!pos[d.id]&&next<free.length)pos[d.id]=free[next++];
      if(rows.every(d=>pos[d.id]))break;
      if(slotCount<pageHeight*35)slotCount=pageHeight*35;
      else {
        // A manual rectangle can intersect at most four grid slots.
        // Extend the existing canvas rather than dropping a registered
        // card or moving any valid saved manual coordinate.
        pageHeight=Math.max(pageHeight+1,Math.ceil((rows.length+3*manual.length)/35));
        slotCount=pageHeight*35;
      }
    }
    if(pageHeight>1)canvas.style.aspectRatio="auto",canvas.style.minHeight=pageHeight*470+"px";
    if(!mode){
      // Count only coordinates actually used. An invalid stored position can fall back to a free grid slot.
      const manual=rows.filter(d=>stored[d.id] && pos[d.id]===stored[d.id]).length;
      const placement=!manual?"자동 배치":manual===rows.length?"사용자 배치":`사용자 배치 ${manual}대 · 자동 배치 ${rows.length-manual}대`;
      const areaName=shown.find(a=>a.id===area)?.name||"선택 영역";
      const scope=cp("span",`구성도만 · ${areaName} ${rows.length}대${rows.length?" · "+placement:""}`);
      scope.className="map-scope";
      scope.title="구성도는 등록된 소속과 화면 배치를 표시합니다. 실제 설치 위치와 다를 수 있습니다.";
      buttons.append(scope);
      const populated=shown.filter(a=>byArea.get(a.id).length);
      if(populated.length>1){
        const overview=cp("div");
        overview.className="area-overview";
        overview.append(cp("strong",runId?`영역별 장비 상태 · #${runId} 기준`:"영역별 등록 장비"));
        const choices=cp("div");
        choices.className="area-choices";
        for(const entry of populated){
          const list=byArea.get(entry.id), counts=new Map();
          for(const d of list){
            const level=deviceLevel(d,statusFor);
            counts.set(level,(counts.get(level)||0)+1);
          }
          const item=button("",()=>{
            switchArea(entry.id);
            el.querySelector('.area-choices [aria-pressed="true"]')?.focus({preventScroll:true});
            const viewport=el.querySelector(".net-top-viewport, .net-top-canvas");
            viewport?.scrollIntoView({block:"nearest",inline:"nearest"});
          },choices);
          item.className="area-choice";
          item.setAttribute("aria-pressed",String(entry.id===area));
          const heading=cp("strong",entry.name);
          heading.append(cp("small",list.length+"대"));
          item.append(heading);
          const stats=cp("span");
          for(const level of ["crit","warn","unknown","pending","excluded","ok"]){
            if(!counts.has(level))continue;
            const count=cp("span",stateLabels[level]+" "+counts.get(level));
            count.className="group-count "+level;
            stats.append(count);
          }
          item.append(stats);
        }
        overview.append(choices);
        el.append(overview);
      }
    }
    const status=cp("p",message||pendingText());status.setAttribute("role","status");
    (mode?buttons:el).append(status);
    if(mode==="layout"){
      button(grid?"격자 끄기":"격자 맞춤",()=>{grid=!grid;redraw();});
      button(multiple?"다중 선택 끄기":"다중 선택",()=>{multiple=!multiple;selection.clear();redraw();});
      button("현재 영역 기본 배치 복원",()=>change(()=>delete t.positions[area]));
      buttons.append(cp("span","선택 "+selection.size+"대"));
    }
    function commit(id,p,snap=grid){const ids=selection.has(id)?[...selection].filter(i=>pos[i]):[id];const result=move(pos,ids,id,p,snap,cardHeight);
      if(!result){message="영역 밖이나 장비 겹침으로 이동하지 않았습니다.";redraw();return;}change(()=>{message="";t.positions[area]={...(t.positions[area]||{}),...result};});}
    function step(dx,dy){const id=[...selection][0];if(id&&pos[id])commit(id,[pos[id][0]+dx,pos[id][1]+dy],false);}
    if(mode==="layout")for(const [n,x,y] of [["←",-.01,0],["→",.01,0],["↑",0,-.01],["↓",0,.01]])button(n,()=>step(x,y));
    const edges=document.createElementNS("http://www.w3.org/2000/svg","svg");edges.setAttribute("viewBox","0 0 1000 1000");edges.setAttribute("preserveAspectRatio","none");canvas.append(edges);
    edges.dataset.topologyRelations=JSON.stringify(network);
    function visual(id,p){const b=cards[id];b.style.left=p[0]*100+"%";b.style.top=p[1]*100+"%";}
    function lines(positions){
      edges.replaceChildren();
      function line(a,b,rel){const l=document.createElementNS(edges.namespaceURI,"line");
        for(const [key,v] of Object.entries({x1:a[0],y1:a[1],x2:b[0],y2:b[1]}))l.setAttribute(key,v*1000);
        l.dataset.relation=rel.id;if(rel.kind==="wan")l.setAttribute("stroke-dasharray","8 5");edges.append(l);}
      for(const rel of network){
        const attached=rel.members.filter(id=>positions[id]).map(id=>[positions[id][0]+W/2,positions[id][1]+cardHeight/2]);
        if(rel.kind==="pair"&&attached.length===2){line(attached[0],attached[1],rel);continue;}
        if(!attached.length)continue;
        const partial=attached.length<rel.members.length;
        const bus=attached.reduce((sum,p)=>sum+p[1],0)/attached.length;
        const xs=attached.map(p=>p[0]);
        const left=Math.min(...xs),right=partial?Math.min(.99,Math.max(...xs)+.07):Math.max(...xs);
        line([left,bus],[right,bus],rel);
        for(const p of attached)line(p,[p[0],bus],rel);
      }
    }
    const cards={}, point=e=>{const b=canvas.getBoundingClientRect();return [(e.clientX-b.left)/b.width,(e.clientY-b.top)/b.height];};
    canvas.onclick=e=>{if(saving)return;const id=[...selection][0];if(mode==="layout"&&id&&pos[id]&&e.target===canvas)commit(id,point(e));};
    for(const d of rows){if(!pos[d.id])continue;const b=button(d.name,()=>{if(mode!=="layout"){open(d.id);return;}
        if(!multiple)selection.clear();if(selection.has(d.id))selection.delete(d.id);else selection.add(d.id);redraw();},canvas);
      cards[d.id]=b;b.style.height=cardHeight*100+"%";b.dataset.device=d.id;b.title=[d.name,d.host,member(d)?.name||"미분류"].filter(Boolean).join(" · ");
      const name=cp("strong",d.name),level=cp("span");
      level.className="net-top-status";
      b.replaceChildren(name,level,cp("small",member(d)?.name||"미분류"));
      updateState(b,d,statusFor);
      b.setAttribute("aria-pressed",String(selection.has(d.id)));visual(d.id,pos[d.id]);
      if(mode!=="layout")continue;
      b.onkeydown=e=>{if(saving)return;const delta={ArrowLeft:[-.01,0],ArrowRight:[.01,0],ArrowUp:[0,-.01],ArrowDown:[0,.01]}[e.key];if(!delta)return;e.preventDefault();if(!selection.has(d.id)){selection.clear();selection.add(d.id);}step(...delta);[...el.querySelectorAll("[data-device]")].find(x=>x.dataset.device===d.id)?.focus();};
      b.onpointerdown=e=>{if(saving||e.button!==0)return;const origin=point(e), moveIds=selection.has(d.id)?[...selection].filter(id=>pos[id]):[d.id];let moved=false;
        b.setPointerCapture(e.pointerId);
        b.onpointermove=f=>{const p=point(f),delta=p.map((v,i)=>v-origin[i]);if(Math.hypot(...delta)<.008&&!moved)return;moved=true;const current={...pos};for(const id of moveIds){const xy=pos[id].map((v,i)=>v+delta[i]);if(within(xy,cardHeight)){current[id]=xy;visual(id,xy);}}lines(current);};
        b.onpointerup=f=>{if(!moved)return;const p=point(f);if(!selection.has(d.id)){selection.clear();selection.add(d.id);}commit(d.id,pos[d.id].map((v,i)=>v+p[i]-origin[i]));};
        b.onpointercancel=()=>redraw();};
    }
    lines(pos);return true;
  }};
})();
