'use strict';
window.KnowledgePanel=function({authenticated,expired}){
  const $=id=>document.getElementById(id),cache=new Map();
  const labels={work:'工作知识',research:'研究参考',source:'来源原件',people:'人物专库'};
  const notes={work:'列表先显示目录事实；打开详情核当前正文与适用条件，搜索另核可用的现行内容。',research:'研究目录按页读取，详情再核当前状态、差异与限制；收录不代表已采用。',source:'来源原件按需打开，不默认进入工作检索。',people:'人物专库独立管理，不进入默认检索。本入口暂不读取人物资料。'};
  let scope='work',library='',query='',page=1,generation=0,busy=false,readController=null;
  let organizationAllowed=false,organizationFeedback=null;
  const organizationAttempts=new Map(),organizationWindow=24*60*60*1000;
  function saveOrganizationAttempt(selected,entry){
    if(entry)organizationAttempts.set(selected,entry);
    else organizationAttempts.delete(selected);
    try{
      const storageKey='huayang-organization-attempt:'+selected;
      if(entry)sessionStorage.setItem(storageKey,JSON.stringify(entry));
      else sessionStorage.removeItem(storageKey);
    }catch{}
  }
  function pendingOrganizationAttempt(selected){
    let entry=organizationAttempts.get(selected);
    if(!entry){
      try{entry=JSON.parse(sessionStorage.getItem('huayang-organization-attempt:'+selected));}catch{}
    }
    if(entry&&/^[0-9a-f]{32}$/.test(entry.id)&&Date.now()-entry.created>=0&&Date.now()-entry.created<organizationWindow)
      return entry;
    if(entry)saveOrganizationAttempt(selected,null);
    return null;
  }
  function updateOrganize(value){
    const candidate=['work','research'].includes(scope),retry=candidate&&pendingOrganizationAttempt(scope);
    organizationAllowed=candidate&&!!value&&value.organization_allowed!==false;
    const button=$('knowledge-organize');
    button.disabled=(!organizationAllowed&&!retry)||busy;
    button.title=retry?'查询上次提交的原整理编号。':value?.organization_allowed===false&&candidate?'当前范围的整理策略不可用或未授权。':'';
  }
  function showOrganizationFeedback(){
    if(organizationFeedback?.generation!==generation)return;
    const status=$('knowledge-status');
    status.textContent=organizationFeedback.message;
    const link=node('a','查看本次整理 →','text-link');link.href='#scheduler';status.append(' ',link);
  }
  let detailGeneration=0,detailController=null;
  let detailOrigin=null,directoryScroll=0,directoryPageScroll={x:0,y:0},parentDetail=null;
  const node=(tag,text,cls)=>{const el=document.createElement(tag);if(text!==undefined)el.textContent=text;if(cls)el.className=cls;return el;};
  const key=()=>[scope,library,query,page].join('\u0000');
  const hasUnavailable=value=>Number.isSafeInteger(value?.unavailable_count)&&value.unavailable_count>0;
  const narrowDrawer=()=>matchMedia('(max-width:1250px)').matches;
  function drawerMode(){
    const open=!$('knowledge-detail').hidden,modal=open&&narrowDrawer();
    $('knowledge-detail').setAttribute('aria-modal',String(modal));
    $('knowledge-detail-backdrop').hidden=!modal;
    for(const child of $('knowledge-view').children){
      if(child!==$('knowledge-detail')&&child!==$('knowledge-detail-backdrop'))child.inert=modal;
    }
    document.querySelector('.sidebar').inert=modal;document.querySelector('.topbar').inert=modal;
  }
  function cancelDetailRead(){
    ++detailGeneration;
    detailController?.abort();
    detailController=null;
  }
  function closeDetail(restore=true){
    cancelDetailRead();parentDetail=null;$('knowledge-detail').hidden=true;
    $('knowledge-view').classList.remove('has-detail');drawerMode();
    for(const row of $('knowledge-list').querySelectorAll('[data-knowledge-id]'))row.classList.remove('is-selected');
    if(restore){
      $('knowledge-list').scrollTop=directoryScroll;
      window.scrollTo(directoryPageScroll.x,directoryPageScroll.y);
      if(detailOrigin?.isConnected)detailOrigin.focus({preventScroll:true});
    }
    detailOrigin=null;
  }
  function cancelListRead(){
    ++generation;readController?.abort();readController=null;
  }
  function waitForRetry(delay,signal){
    return new Promise(resolve=>{
      if(signal.aborted){resolve();return;}
      const finish=()=>{clearTimeout(timer);signal.removeEventListener('abort',finish);resolve();};
      const timer=setTimeout(finish,delay);
      signal.addEventListener('abort',finish,{once:true});
    });
  }
  async function request(path,body,signal){
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});
    if(signal?.aborted)abort();
    const retryDelays=body===undefined&&signal?[350,900]:[];
    try{
      for(let attempt=0;;attempt++){
        controller.signal.throwIfAborted();
        const response=await fetch('/workbench/api/knowledge'+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body),cache:'no-store',credentials:'same-origin',signal:controller.signal});
        controller.signal.throwIfAborted();
        if(response.status===503&&attempt<retryDelays.length){
          response.body?.cancel().catch(()=>{});
          await waitForRetry(retryDelays[attempt],controller.signal);
          continue;
        }
        if(response.status===401){expired();throw new Error('expired');}
        const value=await response.json();
        controller.signal.throwIfAborted();
        if(!response.ok)throw Object.assign(new Error(value.error||'知识服务暂时无法读取。'),{status:response.status});
        return value;
      }
    }catch(error){
      if(error.name==='AbortError')throw new Error('知识查询超过等待时间，请重试。');
      if(error.name==='TypeError')throw new Error('无法连接知识服务，网络恢复后请重试。');
      if(error.name==='SyntaxError')throw new Error('知识服务暂时未返回有效结果，请重试。');
      throw error;
    }
    finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);}
  }
  function returnToDirectory(){
    query='';page=1;
    $('knowledge-query').value='';
    refresh();
    $('knowledge-query').focus();
  }
  function appendDirectoryReturn(){
    if(!query)return;
    const back=node('button','返回目录','text-link');back.type='button';
    back.addEventListener('click',returnToDirectory);$('knowledge-list').append(back);
  }
  function appendRetry(){
    const retry=node('button','重试','text-link');retry.type='button';
    retry.addEventListener('click',()=>{
      $('knowledge-query').value=query;
      $('knowledge-query').focus({preventScroll:true});
      refresh();
    });
    $('knowledge-list').append(retry);
  }
  function renderPagination(value){
    const hasItems=Boolean(value?.items.length);
    $('knowledge-pagination').hidden=!hasItems;
    const classified=query&&hasItems&&value.items.every(item=>typeof item.full_query_match==='boolean');
    if(classified){
      const exact=value.items.filter(item=>item.full_query_match).length;
      $('knowledge-page').textContent='完整匹配 '+exact+' 篇'+(value.items.length>exact?' · 相关资料 '+(value.items.length-exact)+' 篇':'');
    }else{
      $('knowledge-page').textContent=hasItems?'第 '+page+' 页'+(Number.isInteger(value.total)?' · '+value.total+' 条':''):'';
    }
    $('knowledge-prev').disabled=!hasItems||page<=1;
    $('knowledge-next').disabled=!hasItems||!value.has_more;
  }
  function listStatus(value, timestamp, cached=false){
    const limit=value.recall_complete===false?'搜索范围有限，可能有遗漏。':'';
    if(limit&&!value.items.length)return cached?'显示最近结果 · '+limit:limit;
    const updated=cached?'显示最近结果':value.eligibility_verified===false?'目录已更新':'已更新';
    return updated+' · '+new Date(value.checked_at||timestamp).toLocaleString('zh-CN',{hour12:false})+(limit?' · '+limit:'');
  }
  function render(value){
    const focused=detailOrigin||document.activeElement,entryId=focused?.dataset?.entryId;
    let newFocus=$('knowledge-query');
    $('knowledge-list').replaceChildren();
    $('knowledge-library').replaceChildren();
    for(const [index,id] of (value.libraries||[]).entries()){const option=node('option',labels[scope]+' '+(index+1));option.value=id;$('knowledge-library').append(option);}
    $('knowledge-library-label').hidden=(value.libraries||[]).length<=1;
    $('knowledge-library').value=value.knowledge_base_id||'';
    if(value.items?.length){
      const relatedOnly=query&&value.items.every(item=>item.full_query_match===false);
      const table=node('table',undefined,'knowledge-table');table.setAttribute('aria-label',labels[scope]+'目录');
      const head=node('thead'),heading=node('tr');
      for(const label of ['知识名称','范围','操作']){const th=node('th',label);th.scope='col';heading.append(th);}head.append(heading);table.append(head);
      const body=node('tbody');
      for(const item of value.items){
        const row=node('tr');row.dataset.knowledgeId=item.id;
        const nameCell=node('td'),title=node('button',item.title||item.theme||'未命名条目','knowledge-title-button');title.type='button';title.setAttribute('aria-haspopup','dialog');
        title.addEventListener('click',()=>detail(item.id,scope,title));nameCell.append(title);
        if(!relatedOnly&&item.full_query_match===false)nameCell.append(node('span','相关资料','knowledge-row-status'));
        const scopeCell=node('td',item.purpose||labels[scope],'knowledge-scope-cell');
        if(item.eligibility_verified!==false&&(item.status_label||item.status))scopeCell.append(node('span',item.status_label||item.status,'knowledge-row-status'));
        if(item.issues?.length)scopeCell.append(node('span','待核 '+item.issues.length+' 项','knowledge-row-status'));
        const actionCell=node('td'),button=node('button','查看详情','knowledge-row-action');button.type='button';button.setAttribute('aria-label','查看详情：'+(item.title||item.theme||'未命名条目'));button.setAttribute('aria-haspopup','dialog');
        title.dataset.entryId=button.dataset.entryId=item.id;
        if(entryId===item.id){
          newFocus=focused.className==='knowledge-title-button'?title:button;
          if(detailOrigin)row.classList.add('is-selected');
        }
        const arrow=document.createElementNS('http://www.w3.org/2000/svg','svg');arrow.setAttribute('viewBox','0 0 16 16');arrow.setAttribute('aria-hidden','true');const path=document.createElementNS('http://www.w3.org/2000/svg','path');path.setAttribute('d','m6 3 5 5-5 5');arrow.append(path);button.append(arrow);
        button.addEventListener('click',()=>detail(item.id,scope,button));actionCell.append(button);row.append(nameCell,scopeCell,actionCell);body.append(row);
      }
      table.append(body);
      if(relatedOnly){
        const group=node('details',undefined,'knowledge-related');
        group.open=Boolean(entryId&&value.items.some(item=>item.id===entryId));
        group.append(node('summary','查看相关资料（'+value.items.length+' 篇）'),table);
        $('knowledge-list').append(node('p','返回的资料中没有与“'+query+'”完整匹配的标题或正文。','empty'),group);
        appendDirectoryReturn();
      }else{
        $('knowledge-list').append(table);
      }
    }
    if(!value.items?.length){
      const message=query?'在'+labels[scope]+'中未找到与“'+query+'”匹配的内容。':'当前范围暂无符合条件的内容。';
      $('knowledge-list').append(node('p',message,'empty'));
      appendDirectoryReturn();
    }
    if(query&&hasUnavailable(value)){
      const notice=node('p','有 '+value.unavailable_count+' 篇资料暂时无法核对。','knowledge-retry-note');
      notice.setAttribute('role','status');$('knowledge-list').append(notice);appendRetry();
    }
    renderPagination(value);
    if(entryId){
      if(detailOrigin)detailOrigin=newFocus;
      else newFocus.focus({preventScroll:true});
    }
  }
  async function refresh(force=true){
    if(!authenticated())return;closeDetail(false);cancelListRead();const requestToken=generation,selected=key(),cached=cache.get(selected),prior=cached?.value;
    $('knowledge-scope-note').textContent=notes[scope];
    $('knowledge-query').disabled=scope==='people';updateOrganize(prior);
    if(scope==='people'){
      $('knowledge-list').replaceChildren(node('p','人物资料保留在独立入口，自动更新暂缓。','empty'));
      const link=node('a','前往人物分析 →','text-link');link.href='#people';$('knowledge-list').append(link);
      $('knowledge-status').textContent='未读取人物资料。';renderPagination();return;
    }
    if(prior){render(prior);if(!force&&Date.now()-cached.time<60000){$('knowledge-status').textContent=listStatus(prior,cached.time,true);return;}}
    else{
      $('knowledge-list').replaceChildren(node('p','正在读取…','footnote'));
      renderPagination();
    }
    $('knowledge-status').textContent=prior?'显示最近结果，正在更新…':'正在读取'+labels[scope]+'…';
    readController=new AbortController();
    try{
      const value=await request('?'+new URLSearchParams({scope,query,page:String(page),...(library?{library}:{})}),undefined,readController.signal);
      if(requestToken!==generation||!authenticated())return;
      if(!value||!Array.isArray(value.items))throw new Error('知识结果格式待核实。');
      cache.set(selected,{value,time:Date.now()});if(cache.size>12)cache.delete(cache.keys().next().value);render(value);
      updateOrganize(value);
      $('knowledge-status').textContent=listStatus(value,Date.now());
    }catch(error){
      if(requestToken!==generation||!authenticated())return;
      if(!prior&&query){
        $('knowledge-list').replaceChildren(node('p',error.message,'empty'));
        appendRetry();
        appendDirectoryReturn();
        $('knowledge-status').textContent='';
      }else{
        if(!prior)$('knowledge-list').replaceChildren();
        if(query&&!hasUnavailable(prior))appendRetry();
        $('knowledge-status').textContent=(prior?'保留最近结果 · ':'')+error.message;
      }
    }
    showOrganizationFeedback();
  }
  function returnToDetail(){
    if(!parentDetail)return;
    const parent=parentDetail;
    cancelDetailRead();parentDetail=null;
    const state=$('knowledge-detail-state');
    $('knowledge-detail-title').textContent=parent.title;
    state.textContent=parent.stateText;
    state.className=parent.stateClass;
    $('knowledge-detail-body').replaceChildren(...parent.children);
    $('knowledge-detail').querySelector('.drawer-content').scrollTop=parent.scrollTop;
    parent.origin.focus({preventScroll:true});
  }
  function openSource(id,origin){
    if(!id)return;
    const state=$('knowledge-detail-state');
    parentDetail={
      title:$('knowledge-detail-title').textContent,
      stateText:state.textContent,
      stateClass:state.className,
      children:[...$('knowledge-detail-body').children],
      scrollTop:$('knowledge-detail').querySelector('.drawer-content').scrollTop,
      origin
    };
    detail(id,'source');
  }
  async function detail(id,requestedScope=scope,origin=null){
    if(!id)return;
    cancelDetailRead();
    const token=detailGeneration,selectedScope=requestedScope;
    detailController=new AbortController();
    if(origin){
      parentDetail=null;detailOrigin=origin;directoryScroll=$('knowledge-list').scrollTop;directoryPageScroll={x:window.scrollX,y:window.scrollY};
      for(const row of $('knowledge-list').querySelectorAll('[data-knowledge-id]'))row.classList.toggle('is-selected',row.dataset.knowledgeId===id);
    }
    const drawer=$('knowledge-detail'),title=$('knowledge-detail-title'),state=$('knowledge-detail-state'),body=$('knowledge-detail-body');
    drawer.hidden=false;
    title.textContent=selectedScope==='source'?'正在读取来源原件…':'正在读取详情…';
    state.textContent='';state.classList.remove('adopted');body.replaceChildren();
    let initialFocus=$('knowledge-detail-close');
    if(parentDetail){
      const back=node('button','返回知识详情','knowledge-source');back.type='button';
      back.addEventListener('click',returnToDetail);body.append(back);initialFocus=back;
    }
    const initialChildCount=body.children.length;
    $('knowledge-view').classList.add('has-detail');drawerMode();
    drawer.querySelector('.drawer-content').scrollTop=0;initialFocus.focus({preventScroll:true});
    try{
      const value=await request('/'+encodeURIComponent(id)+'?'+new URLSearchParams({scope:selectedScope}),undefined,detailController.signal);if(token!==detailGeneration||!authenticated())return;
      title.textContent=value.title||'知识详情';
      state.textContent=(value.status_label||value.status||'状态待确认')+(value.purpose?' · '+value.purpose:'');
      state.classList.toggle('adopted',value.status==='adopted');
      const fields=[['主要结论',value.conclusion],['适用条件',value.conditions?.join('；')],['排除条件',value.exclusions?.join('；')],['正文',value.content||value.text]];
      for(const [label,text]of fields)if(text){body.append(node('h3',label),node('p',text));}
      if(value.sources?.length){
        body.append(node('h3','来源原件'));
        for(const source of value.sources){
          if(source&&typeof source==='object'&&typeof source.document_id==='string'){
            const button=node('button',source.title||'查看来源原件','knowledge-source');button.type='button';
            button.addEventListener('click',()=>openSource(source.document_id,button));body.append(button);
          }else body.append(node('p',typeof source==='string'?source:source?.title||'来源待核'));
        }
      }
      if(selectedScope==='source'&&value.original_url==='/workbench/api/knowledge/'+encodeURIComponent(id)+'/original?scope=source'){
        const link=node('a','打开原件','knowledge-source');link.href=value.original_url;link.target='_blank';link.rel='noopener';body.append(link);
      }
      if(body.children.length===initialChildCount)body.append(node('p','正文暂不可用，状态保持待确认。'));
    }catch(error){
      if(token!==detailGeneration||!authenticated())return;
      title.textContent=selectedScope==='source'?'来源原件未能读取':'详情未能读取';
      state.textContent=error.message;
      const retry=node('button','重试','knowledge-source');retry.type='button';
      retry.addEventListener('click',()=>detail(id,selectedScope));body.append(retry);
    }
  }
  async function organize(){
    const selected=scope,attempt=pendingOrganizationAttempt(selected);
    if(busy||(!organizationAllowed&&!attempt))return;
    busy=true;$('knowledge-organize').disabled=true;const token=generation;
    let entry;
    const clearAttempt=()=>{if(entry&&pendingOrganizationAttempt(selected)?.id===entry.id)saveOrganizationAttempt(selected,null);};
    try{
      entry=attempt||{id:Array.from(crypto.getRandomValues(new Uint8Array(16)),byte=>byte.toString(16).padStart(2,'0')).join(''),created:Date.now()};
      saveOrganizationAttempt(selected,entry);
      const value=await request('/organize',{scope:selected,request_id:entry.id});
      if(!/^system-run-[0-9a-f]{32}$/.test(value?.run_id))throw new Error('整理受理回执暂时无法确认。');
      clearAttempt();
      if(token!==generation||!authenticated())return;
      const waiting={maintenance_resume:'后台维护已暂停，将在恢复后执行。',organization_policy_unavailable:'整理策略暂不可用，恢复后继续。',organization_scope_not_authorized:'等待恢复原整理范围的授权。'};
      const message=value.status==='accepted'?'整理请求已受理。'+(waiting[value.waiting_for]||'等待调度。'):'整理请求已排队，进度与主题结果见调度中心。';
      organizationFeedback={generation:token,message:message+' 运行编号 '+value.run_id+'。'};
      showOrganizationFeedback();
    }
    catch(error){
      if(error.status>=400&&error.status<500)clearAttempt();
      if(token===generation&&authenticated()){
        const retry=pendingOrganizationAttempt(selected);
        $('knowledge-status').textContent=error.message+(retry?' 再次点击可查询原提交。':'');
      }
    }
    finally{busy=false;$('knowledge-organize').disabled=!organizationAllowed&&!pendingOrganizationAttempt(scope);}
  }
  $('knowledge-scope').addEventListener('change',()=>{scope=$('knowledge-scope').value;library='';page=1;refresh();});
  $('knowledge-library').addEventListener('change',()=>{library=$('knowledge-library').value;page=1;refresh();});
  $('knowledge-search-form').addEventListener('submit',event=>{event.preventDefault();query=$('knowledge-query').value.trim();page=1;refresh();});
  $('knowledge-prev').addEventListener('click',()=>{if(page>1){--page;refresh();}});$('knowledge-next').addEventListener('click',()=>{++page;refresh();});
  $('knowledge-organize').addEventListener('click',organize);$('knowledge-detail-close').addEventListener('click',()=>closeDetail());$('knowledge-detail-backdrop').addEventListener('click',()=>closeDetail());
  $('knowledge-detail').addEventListener('keydown',event=>{
    if(event.key==='Escape'){event.preventDefault();if(parentDetail)returnToDetail();else closeDetail();return;}
    if(event.key==='Tab'&&narrowDrawer()){
      const controls=[...$('knowledge-detail').querySelectorAll('button:not([disabled]),a[href],[tabindex="0"]')].filter(el=>!el.hidden),first=controls[0],last=controls.at(-1);
      if(event.shiftKey&&document.activeElement===first){event.preventDefault();last?.focus();}
      else if(!event.shiftKey&&document.activeElement===last){event.preventDefault();first?.focus();}
    }
  });
  window.addEventListener('resize',drawerMode);
  function close(){closeDetail(false);cancelListRead();}
  return {open:()=>refresh(false),refresh,close,reset(){close();cache.clear();busy=false;organizationFeedback=null;for(const kind of ['work','research'])saveOrganizationAttempt(kind,null);scope='work';library='';query='';page=1;updateOrganize();$('knowledge-scope').value=scope;$('knowledge-query').value='';$('knowledge-list').replaceChildren();}};
};
