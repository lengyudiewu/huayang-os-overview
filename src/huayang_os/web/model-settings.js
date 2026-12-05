'use strict';
window.ModelSettingsPanel = function ({authenticated, expired}) {
  const $ = id => document.getElementById(id);
  const labels = {
    saved_conclusion:'已保存结论筛选', duplicate_catalog:'知识目录查重',
    organization_catalog:'整理主题筛选', organization_catalog_recovery:'整理筛选恢复',
    rsi_candidate:'RSI 改进提案', knowledge_retirement_catalog:'过时知识筛选',
    published_unit:'历史成果兼容任务', public_conclusion:'公开结论整理',
    knowledge_organization:'知识合并', knowledge_retirement:'知识退出判断',
    research_absorption:'研究吸收判断', feedback_classify:'会话反馈分类',
    engineering_implement:'工程与技能修改', engineering_review:'工程独立审阅',
    weknora_upgrade_assessment:'知识服务升级评估'
  };
  const groups = [
    ['知识整理与研究', ['saved_conclusion','public_conclusion','duplicate_catalog','organization_catalog',
      'organization_catalog_recovery','knowledge_organization','knowledge_retirement_catalog','knowledge_retirement',
      'research_absorption','published_unit']],
    ['工程与反馈', ['engineering_implement','engineering_review','rsi_candidate','feedback_classify']],
    ['其他任务', ['weknora_upgrade_assessment']]
  ];
  const efforts = {none:'无',minimal:'最轻',low:'低',medium:'中',high:'高',xhigh:'很高',max:'最高',ultra:'超高'};
  const nativePurposes = {qa:'知识问答',summary:'知识摘要',duplicate:'知识查重',organization:'知识整理',review:'知识分析审阅'};
  let data=null, draft=null, dirty=false, writing=false, generation=0, loading=null, writeUnconfirmed=false, editingRole=null;
  let formRevision=0;
  const unsubmittedForms=new Set();
  const formFields={
    connection:['model-connection-id','model-connection-provider','model-connection-application','model-connection-policy'],
    manual:['model-manual-connection','model-manual-id'],
    route:['model-route-connection','model-route-provider'],
  };
  const parameterEdits=new Map(), invalidParameters=new Set(), taskControls=new Set();
  const clone = value => JSON.parse(JSON.stringify(value));
  function node(tag,text,className){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;if(className)el.className=className;return el;}
  function notice(text){$('model-settings-status').textContent=text;}
  function changed(){dirty=true;notice(invalidParameters.size?'最大输出 Token 必须是 1–131072 的整数。':writeUnconfirmed?'上次操作结果待确认。请重新加载核对后再提交。':'有未保存的修改。保存后只影响新任务。');controls();}
  function controls(){
    for(const field of taskControls)field.disabled=writing||!!loading;
    $('model-task-search').disabled=!draft;
    $('model-settings-save').disabled=writing||!!loading||writeUnconfirmed||invalidParameters.size>0||!draft||(!dirty&&data?.configured);
    $('model-settings-refresh').disabled=writing||!!loading||writeUnconfirmed;
    $('model-route-submit').disabled=writing||!!loading||writeUnconfirmed||!draft||!$('model-route-provider').value;
    $('model-settings-discard').disabled=writing||!!loading;
    $('model-settings-discard').textContent=writeUnconfirmed?'重新加载核对':'放弃草稿';
    for(const id of ['model-connection-submit','model-manual-submit'])$(id).disabled=writing||!!loading||writeUnconfirmed||!draft;
    $('model-settings-view').setAttribute('aria-busy',String(writing||!!loading));
  }
  async function request(path,body,method){
    const requestGeneration=generation;
    const response=await fetch('/workbench/api/model-settings'+path,{method:method||(body===undefined?'GET':'POST'),credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
    const value=await response.json();
    if(requestGeneration!==generation)throw new Error('stale');
    if(response.status===401){expired();throw new Error('expired');}
    if(!response.ok){const error=new Error(response.status===409?'配置已变化。请重新加载后重新选择。':response.status===422||response.status===403?'所选模型尚不符合当前套餐、路由或任务能力要求。':'操作未完成，设置保留。请重新加载查看当前状态。');error.status=response.status;throw error;}
    return value;
  }
  function connectionRows(){return data?.catalog?.connections||{};}
  function options(transport,role){
    const values=[];
    for(const [connectionId,connection] of Object.entries(draft.connections)){
      if(connection.transport!==transport||connection.enabled!==true)continue;
      for(const item of connectionRows()[connectionId]?.models||[]){
        const id=transport==='codex_cli'&&connection.auth_mode!=='litellm_api'?(item.slug||item.model_id):(item.gateway_model||item.model_id);
        if(!id)continue;
        const api=connection.auth_mode==='litellm_api';
        const applicationAllowed=transport==='codex_cli'&&!api||item.application_access?.allowed===true;
        const unavailableReason=api&&item.cli_api?.state==='responses_json_schema_unsupported'?'该路由不支持原生 JSON Schema，请显式选择本地校验适配协议':applicationAllowed?'':item.application_access?.reason==='application_model_not_granted'?'应用模型未授权':'应用模型授权待确认';
        const usable=applicationAllowed&&(transport==='codex_cli'?!connectionRows()[connectionId]?.stale&&(!api||item.cli_ready===true&&(!item.authorization||!role||item.authorization.task_roles?.includes(role))):!connectionRows()[connectionId]?.stale&&item.route_verified===true&&item.entitlement?.allowed===true&&item.capabilities?.includes('chat')&&item.capabilities?.includes('json_object')&&(!item.credential_reference||item.credential_reference==='huayang-'+connection.provider_vault_credential_id)&&(connection.billing_policy!=='existing_authorized_litellm_route'||item.authorization?.application_vault_credential_id===connection.application_vault_credential_id&&(!role||item.authorization?.task_roles?.includes(role))));
        values.push({connectionId,id,efforts:item.efforts||[],usable,unavailableReason,source:transport==='codex_cli'&&!api?'native_account_cache':'litellm_configured_route'});
      }
    }
    for(const model of Object.values(draft.models)){
      if(draft.connections[model.connection_id]?.transport!==transport)continue;
      if(!values.some(item=>item.connectionId===model.connection_id&&item.id===model.model_id))
        values.push({connectionId:model.connection_id,id:model.model_id,efforts:[],usable:false,source:model.source});
    }
    return values;
  }
  function modelRef(selected){
    for(const [ref,item] of Object.entries(draft.models))if(item.connection_id===selected.connectionId&&item.model_id===selected.id)return ref;
    let n=1;while(draft.models['configured-'+n])n++;
    const ref='configured-'+n;draft.models[ref]={connection_id:selected.connectionId,model_id:selected.id,source:selected.source};return ref;
  }
  function roleProfile(role){
    const base='task-'+role,current=draft.task_bindings[role];
    const dedicated=current===base||current.startsWith(base+'-')&&/^[1-9][0-9]*$/.test(current.slice(base.length+1));
    if(dedicated&&Object.values(draft.task_bindings).filter(ref=>ref===current).length===1)return draft.profiles[current];
    let id=base,n=1;while(Object.hasOwn(draft.profiles,id))id=base+'-'+n++;
    draft.profiles[id]=clone(draft.profiles[current]);draft.task_bindings[role]=id;return draft.profiles[id];
  }
  function executionLabel(connection){
    if(connection.transport!=='codex_cli')return '网关 API（LiteLLM）';
    return connection.auth_mode==='litellm_api'?'经过网关的 Codex CLI':'本机 Codex CLI';
  }
  function effortLabel(value){return efforts[value]||value||'未设置';}
  function assignment(config,role){
    const profile=config.profiles[config.task_bindings[role]],model=config.models[profile.model_ref];
    return {profile,model,connection:config.connections[model.connection_id]};
  }
  function strength(profile){
    const effort=profile.reasoning_effort||profile.request_parameters?.reasoning_effort;
    return effort?'推理强度 '+effortLabel(effort):'输出上限 '+(profile.request_parameters?.max_tokens??'未设置');
  }
  function taskEditor(role,title,markChanged){
    const {model,connection}=assignment(draft,role),transport=connection.transport;
    const editor=node('div',undefined,'model-task-editor');editor.id='model-edit-'+role;
    const choice=node('label','模型'),parameter=node('label'),select=node('select');
    select.setAttribute('aria-label',title+'的模型');taskControls.add(select);choice.append(select);
    const available=options(transport,role);
    available.forEach((item,index)=>{
      const mode=executionLabel(draft.connections[item.connectionId]);
      const opt=node('option',item.id+' · '+mode+(item.usable?'':' · '+(item.unavailableReason||'待核验')));
      opt.value=String(index);opt.disabled=!item.usable;select.append(opt);
      if(item.connectionId===model.connection_id&&item.id===model.model_id)select.value=String(index);
    });
    let field;
    function fillParameter(){
      if(field)taskControls.delete(field);
      const active=assignment(draft,role).profile;
      if(transport==='codex_cli'){
        parameter.textContent='推理强度';field=node('select');
        const effort=field,list=available[Number(select.value)]?.efforts||[];
        effort.setAttribute('aria-label',title+'的推理强度');
        for(const value of [...new Set([...list,active.reasoning_effort])].filter(Boolean)){
          const opt=node('option',effortLabel(value));opt.value=value;opt.disabled=!list.includes(value);effort.append(opt);
        }
        effort.value=active.reasoning_effort;
        effort.addEventListener('change',()=>{if(writing||loading)return;roleProfile(role).reasoning_effort=effort.value;markChanged();});
      }else{
        parameter.textContent='最大输出 Token';field=node('input');
        const limit=field;limit.type='number';limit.min='1';limit.max='131072';limit.step='1';
        limit.value=parameterEdits.get(role)??String(active.request_parameters.max_tokens);
        limit.setAttribute('aria-label',title+'的最大输出 Token');
        limit.setAttribute('aria-invalid',String(invalidParameters.has(role)));
        limit.addEventListener('input',()=>{
          if(writing||loading)return;
          const raw=limit.value,value=Number(raw);parameterEdits.set(role,raw);
          if(raw.trim()&&Number.isSafeInteger(value)&&value>0&&value<=131072){
            invalidParameters.delete(role);roleProfile(role).request_parameters.max_tokens=value;
          }else invalidParameters.add(role);
          limit.setAttribute('aria-invalid',String(invalidParameters.has(role)));markChanged();
        });
      }
      parameter.append(field);taskControls.add(field);
    }
    select.addEventListener('change',()=>{
      if(writing||loading)return;
      const selected=available[Number(select.value)];if(!selected?.usable)return;
      const profile=roleProfile(role);profile.model_ref=modelRef(selected);
      if(transport==='codex_cli'&&!selected.efforts.includes(profile.reasoning_effort))profile.reasoning_effort=selected.efforts[0];
      fillParameter();markChanged();
    });
    fillParameter();editor.append(choice,parameter);return editor;
  }
  function renderRoles(focusRole){
    const body=$('model-task-rows'), query=$('model-task-search').value.trim().toLowerCase();
    body.replaceChildren();taskControls.clear();
    const known=groups.flatMap(group=>group[1]),unlisted=Object.keys(draft.task_bindings).filter(role=>!known.includes(role));
    let focus,count=0;
    for(const [groupTitle,roles] of [...groups,['更多任务',unlisted]]){
      const available=roles.filter(role=>{
        if(!Object.hasOwn(draft.task_bindings,role))return false;
        const model=assignment(data.configuration,role).model.model_id;
        return [labels[role]||role,role,model].some(value=>value.toLowerCase().includes(query));
      });
      if(!available.length)continue;
      count+=available.length;
      const group=node('div',undefined,'model-task-group');
      group.append(node('h3',groupTitle));
      for(const role of available){
        const title=labels[role]||role,current=assignment(data.configuration,role),editing=editingRole===role;
        const row=node('article',undefined,'model-task-row');row.dataset.modelRole=role;
        const name=node('h4',title),summary=node('div',undefined,'model-task-current');
        summary.append(node('strong',current.model.model_id),
                       node('span',executionLabel(current.connection)+' · '+strength(current.profile)));
        const draftLabel=node('span','有草稿','model-task-draft');
        const markDraft=()=>{
          const next=assignment(draft,role);
          draftLabel.hidden=JSON.stringify(next)===JSON.stringify(current)&&!invalidParameters.has(role);
        };
        markDraft();name.append(draftLabel);
        const toggle=node('button',editing?'收起':'调整模型','model-task-adjust');toggle.type='button';
        toggle.setAttribute('aria-label',(editing?'收起':'调整')+title);
        toggle.setAttribute('aria-expanded',String(editing));toggle.setAttribute('aria-controls','model-edit-'+role);
        toggle.addEventListener('click',()=>{if(writing||loading)return;editingRole=editing?null:role;renderRoles(role);controls();});
        taskControls.add(toggle);if(focusRole===role)focus=toggle;
        row.append(name,summary,toggle);
        if(editing)row.append(taskEditor(role,title,()=>{markDraft();changed();}));
        group.append(row);
      }
      body.append(group);
    }
    const clear=$('model-task-search-clear');
    clear.hidden=!$('model-task-search').value;
    $('model-task-search-status').textContent=query?(count?'找到 '+count+' 项任务':'没有符合条件的任务。'):'';
    focus?.focus();
  }
  function renderNativeKnowledge(){
    const section=$('model-native-knowledge'),body=$('model-native-rows'),value=data.native_knowledge;
    body.replaceChildren();section.hidden=!(typeof value?.model_id==='string'&&Array.isArray(value.purposes));
    if(section.hidden)return;
    const purposes=value.purposes.filter(purpose=>Object.hasOwn(nativePurposes,purpose)).map(purpose=>nativePurposes[purpose]);
    body.append(node('strong',value.model_id),
                node('p','本机 Codex CLI · 推理强度 '+effortLabel(value.reasoning_effort)+' · 固定配置','footnote'),
                node('p',purposes.join('、'),'model-native-purposes'));
  }
  function renderCatalog(){
    const body=$('model-catalog-rows');body.replaceChildren();
    const rows=data.catalog?.provider_catalog?.models||[];
    const selector=$('model-route-provider'),selected=selector.value;selector.replaceChildren();selector.disabled=writing;
    const empty=node('option','请选择套餐支持的文本模型');empty.value='';selector.append(empty);selector.value='';
    for(const item of rows){
      const id=item.provider_model||item.provider_catalog_id,eligible=item.entitlement?.allowed===true;
      const configured=Object.values(connectionRows()).some(connection=>(connection.models||[]).some(model=>model.provider_model===item.provider_model&&model.route_verified));
      const capability=(item.capabilities||[]).includes('chat')?'文本':(item.capabilities||[]).join(' / ')||'待确认';
      const expiry=item.entitlement?.expires_at;const status=eligible?(configured?'已接入':'套餐可用 · 尚未接入'):'套餐范围未确认';
      const row=node('tr');row.append(node('td',id),node('td',capability),node('td',status+(expiry?' · 有有效期':'')));body.append(row);
      if(eligible&&item.capabilities?.includes('chat')&&item.capabilities?.includes('json_object')){const opt=node('option',id);opt.value=item.provider_model;selector.append(opt);if(opt.value===selected)selector.value=selected;}
    }
    if(!rows.length){const row=node('tr'),cell=node('td','模型目录暂不可用；已保存的任务选择仍保留。');cell.setAttribute('colspan','3');row.append(cell);body.append(row);}
    $('model-catalog-note').textContent=data.catalog?.provider_catalog?.stale?'当前显示缓存目录，刷新后再确认新增模型。':'供应商目录、套餐范围与已接入状态分别显示；目录出现不表示当前套餐可调用。';
  }
  function fillRefs(id, rows, selected){
    const select=$(id);select.replaceChildren();const empty=node('option','请选择已启用的公开引用');empty.value='';select.append(empty);select.value='';
    for(const row of rows||[]){if(row.enabled!==true)continue;const opt=node('option',(row.name||row.id)+' · '+row.id);opt.value=row.id;select.append(opt);}
    select.value=selected||'';select.disabled=writing;
  }
  function editConnection(id){
    if(writing||loading||writeUnconfirmed)return;
    const item=draft.connections[id];$('model-connection-id').value=id;$('model-connection-id').disabled=true;
    fillRefs('model-connection-provider',data.credentials,item.provider_vault_credential_id);
    fillRefs('model-connection-application',data.application_credentials,item.application_vault_credential_id);
    $('model-connection-policy').value=item.billing_policy;$('model-connection-submit').textContent='更新连接草稿';
  }
  function renderConnections(){
    const area=$('model-connection-list'),selector=$('model-route-connection'),manual=$('model-manual-connection');
    const selected=selector.value,manualSelected=manual.value;area.replaceChildren();selector.replaceChildren();manual.replaceChildren();selector.disabled=manual.disabled=writing;
    for(const [id,item] of Object.entries(draft.connections)){
      const section=node('div',undefined,'model-connection'),title=node('strong',item.transport==='codex_cli'?(item.auth_mode==='litellm_api'?'CLI · 网关 API':'CLI · 已登录账户'):'API 连接 · '+id);
      const credential=data.credentials?.find(row=>row.id===item.provider_vault_credential_id);
      section.append(title,node('p',item.transport==='codex_cli'?(item.auth_mode==='litellm_api'?'引用 API 连接 '+item.api_connection_id+'。Responses 与输出格式兼容性以实际请求回执为准。':'复用本机已登录的 Codex 账号。'):(credential?.name||item.provider_vault_credential_id)+' · '+(item.enabled?'已启用':'未启用'),'footnote'));
      if(item.auth_mode==='litellm_api'){
        const protocol=node('select');protocol.disabled=writing||writeUnconfirmed;protocol.setAttribute('aria-label','CLI 输出协议');
        for(const [value,label] of [['native_json_schema','原生 JSON Schema'],['validated_json_object','JSON 对象 · 本地严格校验']]){const opt=node('option',label);opt.value=value;protocol.append(opt);}
        protocol.value=item.output_protocol||'native_json_schema';protocol.addEventListener('change',()=>{if(writing||loading||writeUnconfirmed)return;item.output_protocol=protocol.value;changed();});section.append(protocol);
        for(const route of connectionRows()[id]?.models||[]){const state=route.cli_api?.state;
          const status=state==='responses_json_schema_unsupported'?'不支持原生 JSON Schema':state==='feedback_cli_json_object_validated'?'JSON 对象已通过实际本地校验':route.cli_api?.output_protocol==='validated_json_object'?'本地严格校验适配 · 实际协议待验':'原生输出格式待实际验证';
          section.append(node('p',(route.gateway_model||route.model_id)+' · '+status,'footnote'));}
      }
      if(item.transport!=='codex_cli'){
        const edit=node('button','编辑'),toggle=node('button',item.enabled?'停用':'启用');edit.type=toggle.type='button';edit.disabled=toggle.disabled=writing||writeUnconfirmed;
        edit.addEventListener('click',()=>editConnection(id));toggle.addEventListener('click',()=>{if(writing||loading||writeUnconfirmed)return;item.enabled=!item.enabled;changed();render();});section.append(edit,toggle);
        const cli=node('button','供 CLI 使用');cli.type='button';cli.disabled=writing||writeUnconfirmed||!item.enabled;
        cli.addEventListener('click',()=>{if(writing||loading||writeUnconfirmed)return;
          const ref='cli-api-'+id;if(draft.connections[ref])return;
          draft.connections[ref]={transport:'codex_cli',enabled:true,auth_mode:'litellm_api',api_connection_id:id};
          changed();render();notice('CLI 网关连接已加入草稿。保存并刷新目录后可为 CLI 任务选择模型；已在途任务保持原配置。');});section.append(cli);
        const link=node('a','管理 API 凭证','text-link');link.href='#credentials';section.append(link);
        for(const route of connectionRows()[id]?.models||[]){const applicationAllowed=route.application_access?.allowed===true;const ready=route.route_verified&&route.entitlement?.allowed&&applicationAllowed;
          const unavailable=route.route_verified&&!applicationAllowed?(route.application_access?.reason==='application_model_not_granted'?'技术已配置 · 应用模型未授权':'技术已配置 · 应用模型授权待确认'):'技术已配置 · 当前连接的精确授权或能力尚缺';
          section.append(node('p',(route.gateway_model||route.model_id)+' ← '+(route.provider_model||'供应商模型待核')+' · '+(ready?'授权与能力已确认':unavailable),'footnote'));}
        if(!connectionRows()[id])section.append(node('p','保存连接后刷新模型目录，核对既有路由及精确授权。','footnote'));
        // Automatic route creation remains exclusive to the current MiMo plan.
        if(item.enabled&&(item.billing_policy==='existing_mimo_token_plan'||!item.billing_policy)){const opt=node('option',id);opt.value=id;selector.append(opt);if(id===selected||!selector.value)selector.value=id;}
      }
      if(item.enabled){const opt=node('option',id+(item.transport==='codex_cli'?' · Codex':' · LiteLLM'));opt.value=id;manual.append(opt);if(id===manualSelected||!manual.value)manual.value=id;}
      area.append(section);
    }
    if(!$('model-connection-id').disabled){fillRefs('model-connection-provider',data.credentials,$('model-connection-provider').value);fillRefs('model-connection-application',data.application_credentials,$('model-connection-application').value);}
    $('model-connection-policy').disabled=writing;
  }
  function connectionDraft(event){
    event.preventDefault();if(writing||loading||writeUnconfirmed||!draft)return;
    const id=$('model-connection-id').value.trim(),provider=$('model-connection-provider').value,application=$('model-connection-application').value,policy=$('model-connection-policy').value;
    if(!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$/.test(id)||!provider||!application){notice('请填写连接名称并选择两个已启用的凭证公开引用。');return;}
    if(draft.connections[id]&&!$('model-connection-id').disabled){notice('连接名称已存在，请点击该连接的编辑按钮。');return;}
    if(policy==='existing_mimo_token_plan'&&application!=='knowledge-plan-access'){notice('MiMo 现有套餐须使用原套餐网关应用引用。');return;}
    draft.connections[id]={transport:'litellm',enabled:draft.connections[id]?.enabled??true,provider_vault_credential_id:provider,application_vault_credential_id:application,billing_policy:policy};
    unsubmittedForms.delete('connection');
    $('model-connection-id').disabled=false;$('model-connection-id').value='';$('model-connection-submit').textContent='加入连接草稿';changed();render();
  }
  function manualDraft(event){
    event.preventDefault();if(writing||loading||writeUnconfirmed||!draft)return;
    const connectionId=$('model-manual-connection').value,id=$('model-manual-id').value.trim(),connection=draft.connections[connectionId];
    const selected=options(connection?.transport).find(item=>item.connectionId===connectionId&&item.id===id&&item.usable);
    if(!selected||connectionRows()[connectionId]?.stale){notice('未找到此连接下可用的精确模型。API 请填写已有 LiteLLM 路由名，并先刷新目录核验授权与 chat/JSON 能力；供应商模型 ID 不能替代路由名。');return;}
    const ref=modelRef({...selected,source:'manual'});draft.models[ref].source='manual';unsubmittedForms.delete('manual');$('model-manual-id').value='';changed();render();notice('手填模型已核验并加入草稿，请在任务中选择后保存。');
  }
  function render(){if(!draft)return;renderRoles();renderNativeKnowledge();renderConnections();renderCatalog();controls();}
  async function load(force=false,discard=false){
    if(!authenticated()||loading||writing)return;
    if(data&&!force){render();return;}
    if((dirty||unsubmittedForms.size)&&!discard){notice('未保存的修改已保留。请先保存或放弃草稿。');return;}
    const token=++generation, previousFormRevision=formRevision;loading=token;controls();notice('正在读取模型配置…');
    try{const value=await request('');if(token!==generation||!authenticated())return;
      if(!value.configuration?.task_bindings||!value.configuration?.connections||!Number.isSafeInteger(value.configuration.revision))throw new Error('配置格式暂不可读。');
      if(formRevision!==previousFormRevision){notice('未保存的修改已保留。请先保存或放弃草稿。');return;}
      resetForms();
      data=value;draft=clone(value.configuration);dirty=false;writeUnconfirmed=false;parameterEdits.clear();invalidParameters.clear();render();notice(value.configured?'':'尚未启用统一配置。当前为原默认分工，保存后启用。');
    }catch(error){if(token===generation)notice(error.message==='expired'?'登录已过期。':error.message);}
    finally{if(loading===token)loading=null;controls();}
  }
  async function save(){
    if(!draft||writing||loading||invalidParameters.size||writeUnconfirmed)return;writing=true;const token=generation,payload={configuration:clone(draft),expected_revision:data.configuration.revision};render();notice('正在保存…');
    try{const value=await request('',payload,'PUT');if(token!==generation||!authenticated())return;
      if(!Number.isSafeInteger(value.configuration?.revision))throw new Error('invalid-save-response');
      data={...data,...value};draft=clone(value.configuration);dirty=false;parameterEdits.clear();invalidParameters.clear();render();notice('配置已保存，新任务将使用所选模型。');
    }catch(error){if(token===generation){writeUnconfirmed=!error.status||error.status===409||error.status>=500;notice(error.status&&error.status<500?error.message:'保存结果尚未确认，修改已保留。请先重新加载核对当前配置，避免重复提交。');}}
    finally{if(token===generation){writing=false;render();}}
  }
  async function refreshCatalog(){
    if(writing||loading||writeUnconfirmed||!authenticated()||!data)return;const token=generation;writing=true;render();notice('正在刷新模型目录…');
    try{const value=await request('/catalog',{});if(token!==generation||!authenticated())return;data.catalog=value.catalog;render();notice(dirty?'目录已刷新，未保存的修改仍保留。':'模型目录已刷新。');}
    catch(error){if(token===generation)notice(error.message);}finally{if(token===generation){writing=false;render();}}
  }
  async function provision(event){
    event.preventDefault();if(writing||loading||writeUnconfirmed||!draft||!authenticated())return;
    if(dirty||$('model-connection-id').value.trim()){notice('请先保存连接修改，再接入模型；未保存的连接草稿不会用于接入。');return;}
    const provider=$('model-route-provider').value.trim();
    const item=(data.catalog?.provider_catalog?.models||[]).find(row=>row.provider_model===provider);
    if(!item?.entitlement?.allowed||!item.gateway_model){notice('请选择当前套餐支持的文本模型。');return;}
    const gateway=item.gateway_model,connectionId=$('model-route-connection').value,expectedConnectionSha256=data.connection_sha256?.[connectionId];
    if(!/^[a-f0-9]{64}$/.test(expectedConnectionSha256||'')){notice('连接身份尚未确认。请重新加载后再接入模型。');return;}
    writing=true;const token=generation;let routeConfirmed=false;render();notice('正在核对套餐并接入模型…');
    try{const result=await request('/routes',{connection_id:connectionId,expected_connection_sha256:expectedConnectionSha256,provider_model:provider,gateway_model:gateway});if(token!==generation||!authenticated())return;
      routeConfirmed=['confirmed','ready'].includes(result.state);writeUnconfirmed=!routeConfirmed;
      if(routeConfirmed)unsubmittedForms.delete('route');
      notice(writeUnconfirmed?'模型接入回执待确认。重新加载会核对原操作，请勿另建同名模型。':'模型接入已返回。刷新目录后可在任务中选择。');
      const next=await request('/catalog',{});if(token===generation&&authenticated()){data.catalog=next.catalog;render();}
    }catch(error){if(token===generation){writeUnconfirmed=writeUnconfirmed||routeConfirmed||!error.status||error.status===409||error.status>=500;notice(routeConfirmed?'模型接入已确认，但目录尚未核对。请重新加载查看当前状态。':writeUnconfirmed?(error.status===409?error.message:'模型接入结果尚未确认。请重新加载核对原操作，避免重复提交。'):error.message);}}finally{if(token===generation){writing=false;render();}}
  }
  const taskSearch=$('model-task-search');
  taskSearch.addEventListener('input',()=>{if(draft){renderRoles();controls();}});
  $('model-task-search-clear').addEventListener('click',()=>{
    taskSearch.value='';taskSearch.focus();
    if(draft){renderRoles();controls();}
  });
  $('model-settings-save').addEventListener('click',save);
  $('model-settings-refresh').addEventListener('click',refreshCatalog);
  $('model-settings-discard').addEventListener('click',()=>{if(writing)return;load(true,true);});
  function resetForms(){
    unsubmittedForms.clear();
    for(const id of Object.values(formFields).flat())$(id).value='';
    $('model-connection-id').disabled=false;
    $('model-connection-policy').value='existing_mimo_token_plan';
    $('model-connection-submit').textContent='加入连接草稿';
  }
  for(const [form, fields] of Object.entries(formFields)){
    for(const id of fields){
      const noteEdit=()=>{++formRevision;unsubmittedForms.add(form);if(id==='model-route-provider')controls();};
      $(id).addEventListener('input',noteEdit);
      $(id).addEventListener('change',noteEdit);
    }
  }
  $('model-route-form').addEventListener('submit',provision);
  $('model-connection-form').addEventListener('submit',connectionDraft);
  $('model-manual-form').addEventListener('submit',manualDraft);
  return {open(){load();},close(){},refresh(){load(true);},clear(){++generation;loading=null;writing=false;dirty=false;writeUnconfirmed=false;editingRole=null;parameterEdits.clear();invalidParameters.clear();taskControls.clear();data=draft=null;taskSearch.value='';$('model-task-search-clear').hidden=true;$('model-task-search-status').textContent='';$('model-native-knowledge').hidden=true;$('model-advanced').open=false;resetForms();for(const id of ['model-task-rows','model-native-rows','model-catalog-rows','model-connection-list','model-route-provider','model-route-connection'])$(id).replaceChildren();notice('登录后查看模型配置。');controls();}};
};
