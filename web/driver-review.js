/* Local per-device driver review. No credentials, no implicit test or save. */
(() => {
  "use strict";
  const choices = {
    "comware": [["hp_comware", "hp_comware"]],
    "aos-s": [["aruba_procurve","aruba_procurve"],["hp_procurve","hp_procurve"],["aruba_osswitch","aruba_osswitch"]],
    "aos8": [["aruba_os","aruba_os"]]
  };
  const labels = {tcp:"TCP 연결",ssh:"SSH 협상",login:"로그인",initialization:"접속 초기화",identity:"장비 정보 조회"};
  const states = {success:"성공",failed:"실패",unknown:"미확인",not_run:"미실행"};
  const messages = {
    auth_rejected:"로그인이 거부되었습니다. 장비 계정을 확인하세요. 자동 재시도하지 않습니다.",
    identity_unverified:"장비 모델 또는 OS를 확인하지 못했습니다. 기존 설정을 유지합니다.",
    initialization_failed:"로그인은 성공했지만 접속 초기화에 실패했습니다. OS와 드라이버를 확인하세요.",
    driver_mismatch:"OS와 드라이버 조합을 확인하세요.",
    trust_required:"신뢰할 수 있는 SSH 호스트 키를 확인하세요.",
    scope_changed:"장비나 계정 설정이 변경되었습니다. 다시 시험하세요.",
    stale:"장비나 계정 설정이 변경되었습니다. 다시 시험하세요.",
    busy:"다른 작업이 진행 중입니다. 이후 다시 시도하세요.",
    unsupported:"이 장비의 접속 방식은 여기에서 검증할 수 없습니다.",
    unsupported_transport:"Telnet은 신뢰된 접속 시험을 지원하지 않습니다. SSH 또는 별도 확인이 필요합니다.",
    account_required:"이 장비의 현재 계정을 확인하세요.",
    exception_required:"이 장비의 예외 계정을 다시 확인하세요.",
    account_review_required:"이 장비의 현재 계정 확인이 필요합니다.",
    model_mismatch:"조회된 모델이 기존 확인 정보와 다릅니다. 재조회 후 시험하세요.",
    storage_failed:"설정을 저장하지 못했습니다. 기존값을 다시 확인하세요."
  };
  let active=null;
  const el=(tag, text, attrs={})=>{
    const node=document.createElement(tag);
    if(text!==null)node.textContent=text;
    Object.entries(attrs).forEach(([key,value])=>node.setAttribute(key,value));
    return node;
  };
  const button=(id,text)=>el("button",text,{id,type:"button",class:"btn"});
  function valid(platform,driver){return choices[platform]?.some(([value])=>value===driver)===true;}
  function message(status){return messages[status]||"확인하지 못했습니다. 기존 설정은 바뀌지 않았습니다.";}
  function token(){return Array.from(crypto.getRandomValues(new Uint8Array(16)),v=>v.toString(16).padStart(2,"0")).join("");}
  window.openDriverReview = function(device,api,refresh){
    if(active||window.NC_REMOTE||!device||!["BB","WLC","MM"].includes(device.role)||typeof device.id!=="string"||typeof api!=="function")return;
    const dialog=el("dialog",null,{id:"driverReviewDialog","aria-labelledby":"driverReviewTitle",class:"dialog"});
    const heading=el("h2","장비별 접속 설정",{id:"driverReviewTitle"});
    const info=el("strong",[device.name||device.id,device.host].filter(Boolean).join(" · "));
    const osNames={"comware":"HPE Comware","aos-s":"ArubaOS-Switch","aos8":"ArubaOS 8"};
    const current=el("p","현재 설정 · "+(osNames[device.platform]||device.platform||"기본 OS")+" / "+(device.device_type||"기본 드라이버"));
    const scope=el("p","이 장비만 접속 테스트한 뒤 저장합니다. OS나 드라이버를 바꾸면 장비별로 지정한 계정을 다시 입력해야 합니다.",{class:"note"});
    const identity=el("p","",{id:"driverReviewIdentity"});
    const recommend=button("driverReviewRecommend","추천값 불러오기");
    const platform=el("select",null,{id:"driverReviewPlatform","aria-label":"OS",class:"input"});
    platform.append(el("option","OS 선택",{value:""}));
    for(const value of device.role==="BB"?["comware","aos-s"]:["aos8"]){
      platform.append(el("option",osNames[value],{value}));
    }
    const driver=el("select",null,{id:"driverReviewType","aria-label":"드라이버",class:"input"});
    const feedback=el("p","",{id:"driverReviewFeedback",role:"status","aria-live":"polite"});
    const stages=el("dl",null,{id:"driverReviewStages"});
    const recent=el("p","",{id:"driverReviewRecent",class:"note"});
    const actions=el("div",null,{class:"actions"});
    const test=button("driverReviewTest","접속 테스트"), save=button("driverReviewSave","이 장비에 저장"), cancel=button("driverReviewCancel","취소");
    actions.append(cancel,test,save);
    const pl=el("label","OS",{for:platform.id}),dl=el("label","드라이버",{for:driver.id});
    const osField=el("div",null,{class:"field"}), driverField=el("div",null,{class:"field"});
    osField.append(pl,platform);driverField.append(dl,driver);
    const content=el("div",null,{class:"driver-content",tabindex:"0"});
    const fields=el("div",null,{class:"driver-fields"});
    const footer=el("div",null,{class:"driver-footer"});
    fields.append(osField,driverField);
    content.append(heading,info,current,scope,recommend,fields,identity,stages,recent);
    footer.append(feedback,actions);
    dialog.append(content,footer);
    document.body.append(dialog);
    const owner=token(), supported=device.protocol==="ssh";
    let generation=0, receipt=null, tested=null, recommendation=null, busy=false, saving=false, closed=false;
    active=dialog;
    function own(){return active===dialog&&!closed;}
    function request(action,extra={}){return api("/api/driver-review",{action,window:owner,...(action==="cancel"?{}:{device_id:device.id}),...extra});}
    function renderSteps(raw){
      const values=Array.isArray(raw)?Object.fromEntries(raw.filter(row=>Array.isArray(row)&&row.length===2)):raw||{};
      stages.replaceChildren();
      stages.hidden=!Object.keys(labels).some(key=>["success","failed"].includes(values[key]));
      if(stages.hidden)return;
      Object.entries(labels).forEach(([key,title])=>{
        const result=el("dd",states[values[key]]||"미실행");
        if(values[key]==="failed")result.classList.add("driver-failed");
        stages.append(el("dt",title),result);
      });
    }
    function renderIdentity(value){
      const safe=v=>typeof v==="string"?v.slice(0,100):"미확인";
      identity.textContent=value?"장비 정보 · "+[value.hostname,value.model_name,value.platform,value.version].map(safe).join(" · "):"";
    }
    function controls(){
      platform.disabled=driver.disabled=busy||!supported;
      recommend.hidden=!supported||!recommendation;
      recommend.disabled=busy||recommend.hidden;
      test.disabled=busy||!supported||!valid(platform.value,driver.value);
      save.disabled=busy||!receipt||!tested||tested.platform!==platform.value||tested.device_type!==driver.value;
      test.classList.toggle("primary",!test.disabled&&save.disabled);
      save.classList.toggle("primary",!save.disabled);
      cancel.disabled=saving;
      dialog.setAttribute("aria-busy",String(busy));
    }
    function invalidate(){
      ++generation;receipt=null;tested=null;renderSteps(null);renderIdentity(null);
      feedback.textContent=valid(platform.value,driver.value)?"접속 테스트에 성공하면 저장할 수 있습니다.":"OS와 드라이버를 선택하세요.";
      controls();
    }
    function fillDrivers(preferred=""){
      driver.replaceChildren(el("option","드라이버 선택",{value:""}));
      (choices[platform.value]||[]).forEach(([value,label])=>driver.append(el("option",label,{value})));
      driver.value=valid(platform.value,preferred)?preferred:"";
    }
    platform.value=device.role!=="BB"?"aos8":choices[device.platform]?device.platform:"";
    fillDrivers(device.device_type||(device.role!=="BB"?"aruba_os":""));
    renderSteps(null);controls();
    platform.addEventListener("change",()=>{fillDrivers();invalidate();});
    driver.addEventListener("change",invalidate);
    recommend.addEventListener("click",()=>{
      if(!recommendation||busy)return;
      platform.value=recommendation.platform;fillDrivers(recommendation.device_type);invalidate();
    });
    async function close(sendCancel=true){
      if(!own()||saving)return;
      closed=true;++generation;receipt=null;tested=null;active=null;dialog.close();dialog.remove();
      if(sendCancel)try{await request("cancel");}catch{}
    }
    cancel.addEventListener("click",()=>void close());
    dialog.addEventListener("cancel",event=>{event.preventDefault();void close();});
    test.addEventListener("click",async()=>{
      if(!own()||test.disabled)return;
      invalidate();const seq=++generation, candidate={platform:platform.value,device_type:driver.value};
      busy=true;feedback.textContent="접속 테스트 중…";controls();
      try{
        const result=await request("test",candidate);
        if(!own()||seq!==generation)return;
        renderSteps(result.steps);renderIdentity(result.identity);
        if(result.status==="ready"&&typeof result.receipt==="string"&&/^[a-f0-9]{48}$/.test(result.receipt)){
          receipt=result.receipt;tested=candidate;feedback.textContent="접속 테스트 성공. 이 장비에만 저장할 수 있습니다.";
        } else feedback.textContent=message(result.status);
      }catch(error){if(own()&&seq===generation){renderSteps(error?.driverSteps);feedback.textContent=message(error?.statusCode);}}
      finally{if(own()&&seq===generation){busy=false;controls();}}
    });
    save.addEventListener("click",async()=>{
      if(!own()||save.disabled)return;
      const seq=++generation, exact={...tested,receipt};receipt=null;tested=null;busy=true;saving=true;controls();feedback.textContent="이 장비에 저장 중…";
      try{
        const result=await request("save",exact);
        if(!own()||seq!==generation)return;
        if(result.status==="saved"&&result.device?.id===device.id){
          saving=false;await close(false);if(typeof refresh==="function")await refresh(result.device);
        }else feedback.textContent=message(result.status);
      }catch(error){if(own()&&seq===generation)feedback.textContent=message(error?.statusCode);}
      finally{if(own()&&seq===generation){busy=false;saving=false;controls();}}
    });
    dialog.showModal();
    if(!supported){
      scope.hidden=fields.hidden=test.hidden=save.hidden=true;
      feedback.textContent=message(device.protocol==="telnet"?"unsupported_transport":"unsupported");
      return;
    }
    const seq=++generation;
    busy=true;controls();
    void (async()=>{
      try{
        const result=await request("status");
        if(!own()||seq!==generation)return;
        renderIdentity(result.identity);renderSteps(result.steps);
        if(typeof result.recent_error==="string")recent.textContent=result.recent_error.slice(0,300);
        if(valid(result.recommended?.platform,result.recommended?.device_type))recommendation=result.recommended;
        // Show the active default, without automatically choosing a proposed replacement.
        if(!device.device_type&&result.platform===platform.value&&valid(platform.value,result.selected_driver)){
          fillDrivers(result.selected_driver);
          current.textContent="현재 설정 · "+osNames[result.platform]+" / "+result.selected_driver+" (기본값)";
        }
        if(valid(result.pending_choice?.platform,result.pending_choice?.device_type)){
          platform.value=result.pending_choice.platform;fillDrivers(result.pending_choice.device_type);
          recent.textContent="가져온 파일의 요청값 · 아직 시험/적용되지 않음";
        }
        feedback.textContent=valid(platform.value,driver.value)?"선택한 설정으로 접속 테스트를 시작하세요.":
          recommendation?"추천값을 불러오거나 OS와 드라이버를 선택하세요.":"OS와 드라이버를 선택한 뒤 접속 테스트를 시작하세요.";
      }catch(error){if(own()&&seq===generation)feedback.textContent=message(error?.statusCode);}
      finally{if(own()&&seq===generation){busy=false;controls();}}
    })();
  };
})();
