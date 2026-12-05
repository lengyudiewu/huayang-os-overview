'use strict';
const $ = id => document.getElementById(id);
const titles = {home:'首页总览',usage:'模型用量','model-settings':'模型配置',scheduler:'调度中心',library:'知识中心',credentials:'凭证中心',knowledge:'WeKnora 知识库',models:'LiteLLM 模型管理'};
const sectionTitles={home:'overview-title',usage:'usage-page-title','model-settings':'model-settings-title',scheduler:'scheduler-title',library:'knowledge-title'};
const serviceNames = {weknora:'WeKnora 知识库',gateway:'LiteLLM 模型服务',workbench:'花漾 OS 工作台'};
const states = {online:'正常',degraded:'部分功能受限',offline:'无法连接',unknown:'未知',normal:'额度充足',near_limit:'接近上限',stopped:'达到停止额度'};
let current='home', session=null, epoch=0, requestGeneration=0, maintenanceRequest=null;
let modelRequest=null, knowledgeRequest=null, modelOperations=Promise.resolve(), modelClearRequest=null, syncGeneration=0;
let leavingSession=false, frameNavigation=0;
let usageGeneration=0, usageOperations=Promise.resolve();
let usageSnapshot=null, usageModel='', usageMetric='tokens';
let schedulerTimer=null,schedulerRequest=null,schedulerSnapshot=null,schedulerActivitySnapshot=null,schedulerOffset=0;
let schedulerActivityErrorRetried=false;
let schedulerReceiptView=null,lastReceiptList=null,lastReceiptDetail=null;
const schedulerRefreshInterval=15000;
let homeBackgroundTimer=null,homeBackgroundRequest=null,homeBackgroundSnapshot=null,schedulerBackgroundSnapshot=null;
const statusReadTimeout=10000;
const usageCacheTTL=60000,usageCacheLimit=8;
let usageCache=new Map(),usageRequests=new Map(),usageCacheVersion=0,usageSelectionKey='',usageNotice='';
let pricesGeneration=0, pricesSelectionGeneration=0, pricesExchangeGeneration=0, pricesSnapshot=null, pricesWriting=false;
const priceFields=['input','output','cache_read','cache_write'],priceDrafts=new Map();
const authEvent='huayang_workbench_event';
const modelSettingsPanel=window.ModelSettingsPanel?window.ModelSettingsPanel({authenticated:()=>!!session,expired:expireSession}):null;
const knowledgePanel=window.KnowledgePanel?window.KnowledgePanel({authenticated:()=>!!session,expired:expireSession}):null;
const personaPanel=window.PersonaPanel?window.PersonaPanel({authenticated:()=>!!session,expired:expireSession,openNative:url=>{$('knowledge-frame').dataset.target=url;location.hash='#knowledge';show();}}):null;
function active(generation) {return session && epoch===generation;}
function api(path, body, method) {return fetch('/workbench/api/'+path, {method:method||(body===undefined?'GET':'POST'),
  headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body),cache:'no-store',credentials:'same-origin'});}
function clearMaintenance(){maintenanceRequest=null;$('maintenance-check').disabled=false;$('maintenance-results').replaceChildren();
  $('maintenance-status').textContent='尚未检查。每次最多检查 3 个正式知识库，每库 100 条。';}
function queueModelOperation(action){const result=modelOperations.then(action,action);modelOperations=result.catch(()=>{});return result;}
function queueUsageOperation(action){const result=usageOperations.then(action,action);usageOperations=result.catch(()=>{});return result;}
function clearNativeStorage(){
  for(const key of ['weknora_token','weknora_refresh_token','weknora_user','weknora_tenant','weknora_memberships',
    'weknora_selected_tenant_id','weknora_selected_tenant_name','weknora_knowledge_bases','weknora_current_kb','weknora_lite_mode']) localStorage.removeItem(key);
  sessionStorage.removeItem('weknora_lite_last_path');
  document.cookie='token=; Path=/; Max-Age=0; SameSite=Lax';
}
function invalidate(){
  personaPanel?.reset();knowledgePanel?.reset();
  schedulerReceiptView=lastReceiptList=lastReceiptDetail=null;renderSchedulerReceipts(null,'all');
  cancelHomeRefresh();cancelSchedulerRefresh();homeBackgroundSnapshot=null;schedulerSnapshot=null;schedulerBackgroundSnapshot=null;schedulerActivitySnapshot=null;schedulerOffset=0;renderScheduler();renderSchedulerActivity();
  ++epoch;++requestGeneration;++usageGeneration;session=null;modelRequest=null;knowledgeRequest=null;clearMaintenance();clearNativeStorage();
  modelSettingsPanel?.clear();
  for(const name of ['credentials','knowledge','models']){const frame=$(name+'-frame');frame.hidden=true;frame.removeAttribute('src');}
  delete $('knowledge-frame').dataset.target;
  ++usageCacheVersion;usageCache.clear();usageRequests.clear();usageSelectionKey='';
  usageModel='';clearPrices();render({});renderUsage();$('logout').hidden=true;
}
async function clearModelSession(){
  $('models-frame').hidden=true;$('models-frame').removeAttribute('src');
  document.cookie='token=; Path=/; Max-Age=0; SameSite=Lax';
  if(!modelClearRequest){modelClearRequest=queueModelOperation(()=>api('models/logout',{})).catch(()=>{}).finally(()=>{
    document.cookie='token=; Path=/; Max-Age=0; SameSite=Lax';modelClearRequest=null;
  });}
  await modelClearRequest;
}
function loginLocation() {
  return '/workbench/login' + (location.hash === '#login' ? '' : location.hash);
}
function expireSession() {
  if (leavingSession) return;
  leavingSession = true;
  ++syncGeneration;
  invalidate();
  show();
  notice('登录已过期，正在返回登录页。',true);
  clearModelSession().then(() => location.replace(loginLocation()));
}
async function syncSession(){
  if(leavingSession)return;
  const request=++syncGeneration, generation=epoch;
  try{
    const response=await api('session'), result=await response.json();
    if(request!==syncGeneration||generation!==epoch)return;
    if(response.status===401||(response.ok&&result.authenticated===false)){expireSession();return;}
    if(!response.ok||result.authenticated!==true)throw new Error();
    if(session && session.generation!==result.generation)invalidate();
    session=result;
    $('auth-note').hidden=true;show();
  }catch(_){if(request===syncGeneration&&!session)notice('无法确认登录状态，请点击刷新重试。');}
}
async function logout(){
  if(leavingSession)return;
  leavingSession=true;
  ++syncGeneration;invalidate();show();
  try{
    const response=await api('session/logout',{});
    if(!response.ok)throw new Error();
  }catch(_){
    leavingSession=false;
    await clearModelSession();
    await syncSession();
    if(!leavingSession)notice('退出未确认，请重试。');
    return;
  }
  await clearModelSession();
  localStorage.setItem(authEvent,Date.now()+':logout:'+Math.random());
  location.replace('/workbench/login');
}
async function checkMaintenance(){
  if(!session){notice('请先登录工作台。',true);return;}if(maintenanceRequest)return;
  const generation=epoch, request={};maintenanceRequest=request;$('maintenance-check').disabled=true;$('maintenance-results').replaceChildren();
  $('maintenance-status').textContent='正在检查知识，请稍候…';
  try{
    const response=await api('maintenance'),result=await response.json();if(!active(generation))return;
    if(!response.ok){$('maintenance-status').textContent=response.status===409?'已有知识检查正在进行，请稍后再试。':'知识检查未完成：范围、来源或版本需核实，请稍后重试。';
      if(response.status===401){expireSession();}return;}
    const {nodes,total,problems}=maintenanceNodes(result);$('maintenance-results').replaceChildren(...nodes);
    $('maintenance-status').textContent='已检查 '+total+' 条知识，'+(problems?problems+' 项结果需逐条复核。':'未发现待复核问题（仅本次有界检查）。')+' '+checked(result.checked_at);
  }catch(_){if(active(generation)){$('maintenance-results').replaceChildren();$('maintenance-status').textContent='知识检查未完成，请稍后重试。';}}
  finally{if(maintenanceRequest===request){maintenanceRequest=null;$('maintenance-check').disabled=false;}}
}
const issueLabels = {
  missing_tags:'缺标签', unregistered_tags:'标签未登记', normalized_tag_alias_review:'标签别名待复核',
  duplicate_identity:'同一主题重复', normalized_title_duplicate_review:'同名知识待复核',
  source_invalid:'来源失效', source_unverified:'来源未核实', source_version_missing:'来源缺版本',
  missing_sources:'缺来源', metadata_invalid:'记录字段待复核', unstructured_record_review:'旧格式待复核',
  not_adopted:'非当前采用知识', processing_incomplete:'处理未完成', adoption_blocked_review:'适用状态待复核'
};
function maintenanceNodes(value) {
  // Validate every library before publishing a result; never display partial scans.
  if (!value || value.read_only !== true || value.model_calls !== 0 || !Array.isArray(value.libraries) || value.libraries.length > 3) throw new Error();
  const nodes = []; let total = 0, problems = 0;
  for (const [index, library] of value.libraries.entries()) {
    if (library.complete !== true || library.read_only !== true || !Array.isArray(library.items) || library.items.length > 100) throw new Error();
    const aliases = library.tag_alias_candidates || [];
    if (!Array.isArray(aliases) || aliases.length > 100) throw new Error();
    total += library.items.length;
    const section = element('section', undefined, 'maintenance-library');
    section.append(element('h3', '知识库 ' + (index + 1) + ' · ' + library.items.length + ' 条'));
    for (const item of library.items) {
      if (typeof item.title !== 'string' || item.title.length > 200 || !Array.isArray(item.issues) || item.issues.length > 32) throw new Error();
      if (!item.issues.length) continue;
      ++problems;
      const row = element('article', undefined, 'maintenance-item'), labels = element('div', undefined, 'maintenance-labels');
      row.append(element('h4', item.title));
      for (const issue of item.issues) labels.append(element('span', issueLabels[issue] || '待复核', 'maintenance-label'));
      row.append(labels); section.append(row);
    }
    for (const alias of aliases) {
      if (!Array.isArray(alias.names) || alias.names.length > 100 || alias.names.some(name => typeof name !== 'string' || name.length > 200)) throw new Error();
      ++problems; section.append(element('p', '标签别名待复核：' + alias.names.join('、'), 'maintenance-alias'));
    }
    if (section.children.length > 1) nodes.push(section);
  }
  return {nodes, total, problems};
}
function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}
function checked(value, timeZone) {
  if (!value) return '尚无检查记录';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '检查时间未知' : '检查于 ' + date.toLocaleString('zh-CN', {hour12:false,...(timeZone?{timeZone}:{})});
}
function badge(state) {return element('span', states[state] || states.unknown, 'status ' + state);}
function waitingForKnowledgeDatabase(value){return value?.state==='waiting_database'&&value.reason==='unpublished_database_lock';}
function render(value) {
  $('services').replaceChildren(); $('budgets').replaceChildren();
  for (const [key, label] of Object.entries(serviceNames)) {
    const status = value.services?.[key] || {status:'unknown'};
    const card = element('article', undefined, 'card');
    card.append(element('h3', label), badge(status.status), element('p', checked(status.checked_at), 'checked'));
    if(key==='workbench'&&status.status==='degraded'&&waitingForKnowledgeDatabase(value.knowledge_background))
      card.append(element('p','等待本机知识流程数据库。','checked'));
    $('services').append(card);
  }
  for (const budget of value.budgets || []) {
    if (!['near_limit','stopped'].includes(budget.status)) continue;
    $('budgets').append(element('p', '额度提醒：' + budget.label + ' · ' + states[budget.status] + (budget.fresh ? '' : ' · 待更新')));
  }
  $('budgets').hidden=!$('budgets').children.length;
}
function usageNumber(value){return Number.isFinite(value)&&value>=0?value.toLocaleString('zh-CN',{maximumFractionDigits:6}):'未提供';}
function tokenNumber(value){
  if(!Number.isSafeInteger(value)||value<0)return '未提供';
  const [unit,scale]=value>=1e8?['亿',1e8]:value>=1e4?['万',1e4]:['',1];
  return (scale===1?usageNumber(value):(value/scale).toLocaleString('zh-CN',{maximumFractionDigits:2}))+ (unit?' '+unit:'')+' Token';
}
function metric(node,text,exact){node.textContent=text;if(exact){node.setAttribute('title',exact);node.setAttribute('aria-label',exact);}else{node.removeAttribute('title');node.removeAttribute('aria-label');}}
function moneyNumber(value){
  if(!Number.isFinite(value)||value<0)return '未知';
  if(value>0&&value<0.01)return '<0.01 元';
  const [unit,scale]=value>=1e8?['亿元',1e8]:value>=1e4?['万元',1e4]:['元',1];
  return (value/scale).toLocaleString('zh-CN',{minimumFractionDigits:2,maximumFractionDigits:2})+' '+unit;
}
function shanghaiDate(value){const date=new Date(value);if(Number.isNaN(date.getTime()))throw new Error();return date.toLocaleDateString('sv-SE',{timeZone:'Asia/Shanghai'});}
function renderUsageMetrics(prefix,value,message){
  const available=value&&['ok','partial'].includes(value.status);
  const total=available&&value.coverage_status!=='unconfirmed'?tokenNumber(value.total_tokens):'未知',priced=available&&['complete','partial'].includes(value.pricing_status)&&Number.isFinite(value.estimated_cost_cny)&&value.estimated_cost_cny>=0;
  metric($(prefix+'-total'),total,available&&Number.isSafeInteger(value.total_tokens)?usageNumber(value.total_tokens)+' Token':null);
  metric($(prefix+'-cost'),priced?moneyNumber(value.estimated_cost_cny):'未知',priced?value.estimated_cost_cny.toLocaleString('zh-CN',{maximumFractionDigits:6,useGrouping:false})+' 元':null);
  if(prefix==='usage'){metric($('usage-requests'),available?usageNumber(value.request_count)+' 次':'未知');$('usage-breakdown').replaceChildren();
  for(const [key,label] of [['input_tokens','输入'],['output_tokens','输出'],['cache_read_tokens','缓存读取'],['cache_write_tokens','缓存写入']])
    {const row=element('p');metric(row,label+'：'+(available?tokenNumber(value[key]):'未知'),available&&Number.isSafeInteger(value[key])?label+'：'+usageNumber(value[key])+' Token':null);$('usage-breakdown').append(row);}
  }
  const missing=available&&Number.isSafeInteger(value.unpriced_requests)?value.unpriced_requests:0;
  const pricing={complete:'已按模型 API 单价估算',partial:'部分已估算 · '+missing+' 次调用缺少单价',unpriced:'未能估算 · '+missing+' 次调用缺少单价',unknown:'单价信息未知'};
  $(prefix+'-pricing').textContent=available?pricing[value.pricing_status]||pricing.unknown:pricing.unknown;
  $(prefix+'-pricing').dataset.state=available?value.pricing_status:'unknown';
  // The home summary already explains that costs are estimates; retain every partial/unknown warning.
  $(prefix+'-pricing').hidden=prefix==='home-usage'&&available&&value.pricing_status==='complete';
  const unconfirmed=available&&Number.isSafeInteger(value.unconfirmed_requests)?value.unconfirmed_requests:0;
  const coverage=unconfirmed?(value.coverage_status==='unconfirmed'?'用量待确认，Token 与费用未知 · ': '已确认部分用量与费用 · ')+unconfirmed+' 次用量待确认 · ':value?.status==='partial'?'用量已统计，费用部分估算 · ':'';
  $(prefix+'-status').textContent=available?coverage+value.request_count+' 次调用 · '+checked(usageSnapshot?.checked_at,'Asia/Shanghai'):message;
  if(available&&usageNotice)$(prefix+'-status').textContent+=' · '+usageNotice;
}
function renderUsage(value,message='尚未查询模型用量。',notice=''){
  usageNotice=notice;
  const available=value&&['ok','partial'].includes(value.status);
  usageSnapshot=available?value:null;
  const labels={today:'今日','7d':'近7天','30d':'近30天',custom:'自定义'};
  $('home-usage-range').textContent=(labels[$('usage-period').value]||'近30天')+' · 与模型用量页面共用所选范围';
  renderUsageMetrics('home-usage',value,message);
  const lastDay=available&&usageAnalysisAvailable(value)&&value.daily.length?value.daily[value.daily.length-1].date:null;
  $('usage-range').textContent=available?shanghaiDate(value.start)+' 至 '+(lastDay||shanghaiDate(Math.max(new Date(value.start).getTime(),new Date(value.end).getTime()-1)))+' · Asia/Shanghai（北京时间）':'按 Asia/Shanghai（北京时间）统计';
  renderUsageAnalysis(message);
}
function validAnalysisMetrics(value){
  return value&&['ok','partial'].includes(value.status)&&['complete','partial','unpriced','unknown'].includes(value.pricing_status)&&
    validUsageCoverage(value)&&
    ['total_tokens','input_tokens','output_tokens','cache_read_tokens','cache_write_tokens'].every(key=>value[key]===null||(Number.isSafeInteger(value[key])&&value[key]>=0))&&
    (value.estimated_cost_cny===null||(Number.isFinite(value.estimated_cost_cny)&&value.estimated_cost_cny>=0))&&
    Number.isSafeInteger(value.request_count)&&value.request_count>=0&&Number.isSafeInteger(value.unpriced_requests)&&value.unpriced_requests>=0;
}
function validUsageCoverage(value){
  if(value.coverage_status===undefined&&value.unconfirmed_requests===undefined)return true;
  const count=value.unconfirmed_requests;
  return Number.isSafeInteger(count)&&count>=0&&count<=value.request_count&&
    value.coverage_status===(count===0?'complete':count===value.request_count?'unconfirmed':'partial');
}
function usageAnalysisAvailable(value){
  const validDays=days=>Array.isArray(days)&&days.length<=366&&days.every((day,i)=>validAnalysisMetrics(day)&&typeof day.date==='string'&&validUsageDate(day.date)&&(!i||days[i-1].date<day.date));
  return value&&validDays(value.daily)&&Array.isArray(value.models)&&value.models.every(model=>typeof model.model==='string'&&model.model.length>0&&validAnalysisMetrics(model)&&validDays(model.daily));
}
function usageCostText(value,exact=false){
  if(value.coverage_status==='unconfirmed')return '费用待确认';
  if(!['complete','partial'].includes(value.pricing_status)||!Number.isFinite(value.estimated_cost_cny))return '未定价';
  return (exact?value.estimated_cost_cny.toLocaleString('zh-CN',{maximumFractionDigits:6,useGrouping:false})+' 元':moneyNumber(value.estimated_cost_cny))+(value.pricing_status==='partial'?' · 部分估算':'')+(value.coverage_status==='partial'?' · 已确认部分':'');
}
function selectUsageModel(model){usageModel=model;renderUsageAnalysis();}
function renderUsageAnalysis(message='尚未查询模型用量。'){
  const snapshot=usageSnapshot,available=usageAnalysisAvailable(snapshot);
  $('usage-chart').replaceChildren();$('usage-model-rows').replaceChildren();$('usage-model').replaceChildren(element('option','全部模型'));
  $('usage-model').children[0].value='';$('usage-model').disabled=!available;
  $('usage-chart-value').textContent='悬停柱形或用 Tab 键查看每日数值。';
  for(const name of ['tokens','requests','cost'])$('usage-metric-'+name).setAttribute('aria-pressed',String(name===usageMetric));
  if(available){
    if(!snapshot.models.some(model=>model.model===usageModel))usageModel='';
    for(const model of snapshot.models){const option=element('option',model.model);option.value=model.model;$('usage-model').append(option);}
  }
  $('usage-model').value=available?usageModel:'';$('usage-model-all').hidden=!available||!usageModel;
  const selected=available&&usageModel?snapshot.models.find(model=>model.model===usageModel):snapshot;
  renderUsageMetrics('usage',selected,message);
  if(!available){$('usage-analysis-status').textContent=snapshot?'暂无每日与模型分析数据。':'暂无可用的每日分析数据。';return;}
  const models=usageModel?[selected]:snapshot.models;
  for(const model of models){
    const row=element('tr'),name=element('td'),button=element('button',model.model,'usage-model-link');button.type='button';button.addEventListener('click',()=>selectUsageModel(model.model));name.append(button);
    const requests=element('td',usageNumber(model.request_count)+' 次'),tokens=element('td');metric(tokens,tokenNumber(model.total_tokens),Number.isSafeInteger(model.total_tokens)?usageNumber(model.total_tokens)+' Token':null);
    const cost=element('td');metric(cost,usageCostText(model),usageCostText(model,true));row.append(name,requests,tokens,cost);$('usage-model-rows').append(row);
  }
  const zero={status:'ok',total_tokens:0,request_count:0,estimated_cost_cny:0,pricing_status:'complete'};
  const modelDays=new Map((selected.daily||[]).map(day=>[day.date,day]));
  const days=usageModel?snapshot.daily.map(day=>modelDays.get(day.date)||{...zero,date:day.date}):snapshot.daily;
  $('usage-analysis-status').textContent=(usageModel?'所选模型':'全部模型')+' · '+days.length+' 天 · '+(selected.request_count?'悬停或键盘聚焦查看每日明细。':'此范围暂无调用。')+(selected.unconfirmed_requests?' '+selected.unconfirmed_requests+' 次用量待确认，数值仅含已确认部分。':'')+(usageMetric==='cost'?' 费用按当前单价估算，非实际扣费；未定价日不计作零。':'');
  renderUsageChart(days);
}
function usageChartValue(day){
  if(usageMetric==='requests')return {value:day.request_count,label:usageNumber(day.request_count)+' 次'};
  if(usageMetric==='cost')return {value:['complete','partial'].includes(day.pricing_status)?day.estimated_cost_cny:null,label:usageCostText(day,true)};
  return {value:day.total_tokens,label:Number.isSafeInteger(day.total_tokens)?usageNumber(day.total_tokens)+' Token'+(day.coverage_status==='partial'?' · 已确认部分':''):day.coverage_status==='unconfirmed'?'用量待确认':'未提供'};
}
function svgElement(tag,attrs={},text){const node=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [key,value] of Object.entries(attrs))node.setAttribute(key,String(value));if(text!==undefined)node.textContent=text;return node;}
function renderUsageChart(days){
  if(!days.length)return;
  const values=days.map(usageChartValue),positiveMax=Math.max(...values.map(item=>Number.isFinite(item.value)?item.value:0));
  const max=positiveMax>0?positiveMax:1;
  const width=1000,left=86,right=18,top=18,bottom=226,step=(width-left-right)/days.length;
  const svg=svgElement('svg',{viewBox:'0 0 1000 266',role:'group','aria-label':{'tokens':'每日 Token 用量','requests':'每日请求数','cost':'每日预估费用（人民币元）'}[usageMetric]});
  for(let tick=0;tick<=4;tick++){
    const amount=max*tick/4,y=bottom-(bottom-top)*tick/4;
    svg.append(svgElement('line',{x1:left,y1:y,x2:width-right,y2:y,class:'usage-gridline'}));
    const costDecimals=Math.min(12,Math.max(2,2-Math.floor(Math.log10(max))));
    const label=usageMetric==='tokens'?tokenNumber(Math.round(amount)).replace(' Token',''):usageMetric==='cost'?amount.toLocaleString('zh-CN',{maximumFractionDigits:costDecimals})+' 元':usageNumber(Math.round(amount));
    svg.append(svgElement('text',{x:left-10,y:y+4,'text-anchor':'end',class:'usage-axis-label'},label));
  }
  const labelEvery=Math.max(1,Math.ceil(days.length/7));
  days.forEach((day,index)=>{
    const item=values[index],known=Number.isFinite(item.value)&&item.value>=0,x=left+index*step,barHeight=known?Math.max(item.value/max*(bottom-top),2):7;
    const label=day.date+' · '+item.label,group=svgElement('g',{tabindex:0,role:'img','aria-label':label,'data-date':day.date,'data-value':known?item.value:'unknown',class:known?'usage-bar':'usage-bar usage-bar-unknown'});
    group.append(svgElement('title',{},label),svgElement('rect',{x:x+step*.15,y:bottom-barHeight,width:Math.max(step*.7,1),height:barHeight,rx:Math.min(step*.1,3)}));
    for(const event of ['mouseenter','focus'])group.addEventListener(event,()=>{$('usage-chart-value').textContent=label;});
    svg.append(group);
    if(index%labelEvery===0||index===days.length-1)svg.append(svgElement('text',{x:x+step/2,y:bottom+24,'text-anchor':'middle',class:'usage-axis-label'},day.date.slice(5)));
  });
  $('usage-chart').append(svg);
}
function validUsageDate(value){return /^\d{4}-\d{2}-\d{2}$/.test(value)&&Number.isFinite(new Date(value+'T00:00:00+08:00').getTime())&&shanghaiDate(value+'T00:00:00+08:00')===value;}
function invalidateUsagePrices(){
  ++usageCacheVersion;usageRequests.clear();
  for(const entry of usageCache.values())entry.expiresAt=0;
  refreshUsage(true);
}
async function refreshUsage(force=false){
  if(!session)return;const generation=epoch,request=++usageGeneration,period=$('usage-period').value;
  usageSelectionKey='';
  let query='usage?period='+encodeURIComponent(period);
  if(period==='custom'){
    const start=$('usage-start').value,end=$('usage-end').value;
    if(!validUsageDate(start)||!validUsageDate(end)||start>end){renderUsage(undefined,'请选择有效的开始和结束日期，结束日期不得早于开始日期。');return;}
    const days=(new Date(end+'T00:00:00+08:00').getTime()-new Date(start+'T00:00:00+08:00').getTime())/86400000+1;
    if(days>366||end>shanghaiDate(Date.now())){renderUsage(undefined,'最多查看 366 天，结束日期不得晚于今天（北京时间）。');return;}
    query+='&start='+encodeURIComponent(start)+'&end='+encodeURIComponent(end);
  }
  // Relative windows change at Shanghai midnight. Never persist private results.
  const key=query+(period==='custom'?'':'&day='+shanghaiDate(Date.now())),version=usageCacheVersion;
  usageSelectionKey=key;
  const cached=usageCache.get(key);
  if(cached){
    if(force)cached.expiresAt=0;
    renderUsage(cached.value,undefined,cached.expiresAt>Date.now()?'':'显示上次结果，正在更新…');
    if(cached.expiresAt>Date.now())return;
  }else{
    renderUsage(undefined,'正在查询模型用量…');for(const id of ['usage-total','usage-cost','usage-requests','home-usage-total','home-usage-cost'])metric($(id),'查询中…');
  }
  const selected=()=>active(generation)&&request===usageGeneration&&version===usageCacheVersion;
  const failed=message=>{
    if(!selected())return;
    const previous=usageCache.get(key);
    if(previous)renderUsage(previous.value,undefined,'显示上次结果，更新失败，请稍后刷新。');
    else renderUsage(undefined,message);
  };
  try{
    let pending=usageRequests.get(key);
    if(!pending){
      pending={};usageRequests.set(key,pending);
      pending.promise=queueUsageOperation(async()=>{
        // Preserve the server lock boundary, but coalesce repeated same-range reads.
        if(!active(generation)||version!==usageCacheVersion||key!==usageSelectionKey)return null;
        const response=await api(query+(force?'&refresh=1':''));return {response,result:await response.json()};
      }).finally(()=>{if(usageRequests.get(key)===pending)usageRequests.delete(key);});
    }
    const value=await pending.promise;
    if(value&&active(generation)&&value.response.status===401){expireSession();return;}
    if(!value||!selected())return;
    const {response,result}=value;
    if(!response.ok){failed('模型用量暂时无法读取，请稍后刷新。');if(response.status===401){expireSession();}return;}
    if(!result||!['ok','partial','unavailable'].includes(result.status)||result.period!==period||result.timezone!=='Asia/Shanghai')throw new Error();
    if(result.status!=='unavailable'){
      if(!validUsageCoverage(result))throw new Error();
      for(const key of ['total_tokens','input_tokens','output_tokens','cache_read_tokens','cache_write_tokens'])if(result[key]!==null&&(!Number.isSafeInteger(result[key])||result[key]<0))throw new Error();
      if(result.estimated_cost_cny!==null&&(!Number.isFinite(result.estimated_cost_cny)||result.estimated_cost_cny<0))throw new Error();
      if(!Number.isSafeInteger(result.request_count)||result.request_count<0||!Number.isSafeInteger(result.unpriced_requests)||result.unpriced_requests<0)throw new Error();
      if(!['complete','partial','unpriced','unknown'].includes(result.pricing_status)||new Date(result.start).getTime()>new Date(result.end).getTime())throw new Error();
    }
    if(result.status==='unavailable'){failed('用量暂不可用，请稍后重试或缩小时间范围。');return;}
    usageCache.delete(key);usageCache.set(key,{value:result,expiresAt:Date.now()+usageCacheTTL});
    while(usageCache.size>usageCacheLimit)usageCache.delete(usageCache.keys().next().value);
    renderUsage(result);
  }catch(_){failed('模型用量暂时无法读取，请稍后刷新。');}
}
function changeUsagePeriod(){
  ++usageGeneration;usageSelectionKey='';$('usage-custom').hidden=$('usage-period').value!=='custom';
  if($('usage-period').value==='custom')renderUsage(undefined,'选择起止日期后点击“查看”。');else refreshUsage();
}
function refreshHome(force=false){refreshOverview();refreshUsage(force);}
function clearPrices(){
  ++pricesGeneration;++pricesSelectionGeneration;pricesSnapshot=null;pricesWriting=false;
  priceDrafts.clear();
  $('prices-entries').replaceChildren();$('prices-model').replaceChildren();$('prices-model').value='';
  for(const id of ['input','output','cache-read','cache-write','exchange-rate'])$('prices-'+id).value='';
  $('prices-status').textContent='尚未读取定价。';priceButtons();
}
function priceButtons(){
  for(const id of ['prices-save','prices-restore','prices-exchange-save'])$(id).disabled=pricesWriting||!pricesSnapshot;
  $('prices-refresh').disabled=pricesWriting;
  for(const row of $('prices-entries').children)for(const node of row.children)if(node.dataset.priceAction==='restore')node.disabled=pricesWriting;
}
function validPrices(value){
  if(!value||typeof value.revision!=='string'||!value.revision||!['ok','stale','unavailable'].includes(value.refresh_status)||!Number.isFinite(value.exchange_rate_cny_per_usd)||value.exchange_rate_cny_per_usd<=0||!Array.isArray(value.entries)||value.entries.length>500)throw new Error();
  const keys=new Set();
  for(const entry of value.entries){
    for(const key of ['key','provider','model','source'])if(typeof entry[key]!=='string'||entry[key].length>2000)throw new Error();
    if(!entry.key||keys.has(entry.key)||!['CNY','USD'].includes(entry.currency)||!['manual','automatic'].includes(entry.mode)||!['priced','unpriced'].includes(entry.status))throw new Error();keys.add(entry.key);
    for(const key of ['input','output','cache_read','cache_write'])if(entry[key]!==null&&(!Number.isFinite(entry[key])||entry[key]<0))throw new Error();
  }
  return value;
}
function selectedPrice(){return pricesSnapshot?.entries.find(entry=>entry.key===$('prices-model').value);}
function priceField(key){return $('prices-'+key.replace('_','-'));}
function fillPriceEditor(){
  const entry=selectedPrice(),draft=priceDrafts.get(entry?.key);
  $('prices-currency').value=draft?.currency??entry?.currency??'CNY';
  for(const key of priceFields)priceField(key).value=draft?.[key]??(entry?.[key]==null?'':String(entry[key]));
  $('prices-restore').disabled=pricesWriting||!entry||entry.mode!=='manual';
}
function selectPrice(key,focus=false){
  $('prices-model').value=key;++pricesSelectionGeneration;fillPriceEditor();
  if(focus)$('prices-input').focus();
}
function rememberPriceDraft(event){
  const entry=selectedPrice();
  if(!entry||event?.target===$('prices-model'))return;
  const draft={currency:$('prices-currency').value};
  for(const key of priceFields)draft[key]=priceField(key).value;
  priceDrafts.set(entry.key,draft);++pricesSelectionGeneration;
}
function renderPrices(value,fill=true){
  if(!fill&&pricesSnapshot&&value.revision!==pricesSnapshot.revision){
    $('prices-status').textContent='定价已由其他操作更新，已保留当前编辑，请重新加载后再保存。';return;
  }
  pricesSnapshot=value;const selected=$('prices-model').value;
  $('prices-model').replaceChildren();$('prices-entries').replaceChildren();
  for(const entry of value.entries){
    const option=element('option',entry.provider+' · '+entry.model);option.value=entry.key;$('prices-model').append(option);
    const row=element('article',undefined,'price-entry');row.append(element('h3',entry.provider+' · '+entry.model));
    row.append(element('p',(entry.mode==='manual'?'手工价格':'自动价格')+' · '+(entry.status==='priced'?'已定价':'未定价')+' · '+entry.currency+' / 每百万 Token','price-meta'));
    row.append(element('p',[['input','输入'],['output','输出'],['cache_read','缓存读取'],['cache_write','缓存写入']].map(([key,label])=>label+' '+(entry[key]===null?'未知':usageNumber(entry[key]))).join(' · ')));
    row.append(element('p','来源：'+entry.source+' · '+checked(entry.checked_at,'Asia/Shanghai'),'checked'));
    const edit=element('button','编辑价格');edit.type='button';edit.addEventListener('click',()=>selectPrice(entry.key,true));row.append(edit);
    if(entry.mode==='manual'){const restore=element('button','恢复自动');restore.type='button';restore.dataset.priceAction='restore';restore.disabled=pricesWriting;restore.addEventListener('click',()=>writePrice({action:'restore',key:entry.key}));row.append(restore);}
    $('prices-entries').append(row);
  }
  $('prices-model').value=value.entries.some(entry=>entry.key===selected)?selected:(value.entries[0]?.key||'');
  priceButtons();if(fill){$('prices-exchange-rate').value=String(value.exchange_rate_cny_per_usd);fillPriceEditor();}
  const status={ok:'自动价格已更新',stale:'自动价格更新暂未完成，保留最近价格',unavailable:'自动价格暂不可用，未知项目需补充单价'};
  $('prices-status').textContent=status[value.refresh_status]+' · '+checked(value.checked_at,'Asia/Shanghai');
}
async function refreshPrices(force=false){
  if(!session||pricesWriting)return;const generation=epoch,request=++pricesGeneration,selection=pricesSelectionGeneration;
  $('prices-status').textContent='正在读取模型定价…';
  try{
    const response=await (force?api('prices/refresh',{}):api('prices')),result=await response.json();
    if(!active(generation)||request!==pricesGeneration)return;
    if(!response.ok){priceFailure(response.status);return;}
    const previousRevision=pricesSnapshot?.revision;
    renderPrices(validPrices(result),selection===pricesSelectionGeneration);
    if(force||previousRevision!==result.revision)invalidateUsagePrices();
  }catch(_){if(active(generation)&&request===pricesGeneration)$('prices-status').textContent='模型定价暂时无法读取，请稍后重新加载。';}
}
function priceFailure(status){
  $('prices-status').textContent=status===409?'价格已由其他操作更新，请重新加载后再保存。':'定价操作未完成，请稍后重新加载。';
  if(status===401){expireSession();}
}
function priceInput(input,nullable=true){
  const text=input.value.trim();if(!text&&nullable)return null;
  if(!text||!/^\d+(?:\.\d+)?$/.test(text)||!Number.isFinite(Number(text))||Number(text)<0)throw new Error();return Number(text);
}
async function writePrice(change){
  if(!session||!pricesSnapshot||pricesWriting)return;
  const generation=epoch,request=++pricesGeneration,exchangeGeneration=pricesExchangeGeneration,body={revision:pricesSnapshot.revision,...change};
  const submittedDraft=priceDrafts.get(change.key);
  pricesWriting=true;priceButtons();$('prices-status').textContent='正在保存定价…';
  try{
    const response=await api('prices',body,'PUT'),result=await response.json();
    if(!active(generation)||request!==pricesGeneration)return;
    if(!response.ok){priceFailure(response.status);return;}
    validPrices(result);
    if(change.key&&priceDrafts.get(change.key)===submittedDraft)priceDrafts.delete(change.key);
    const exchangeInput=$('prices-exchange-rate').value;
    renderPrices(result);
    if(exchangeGeneration!==pricesExchangeGeneration)$('prices-exchange-rate').value=exchangeInput;
    invalidateUsagePrices();
  }catch(_){if(active(generation)&&request===pricesGeneration)$('prices-status').textContent='定价保存未完成，请重新加载核实后再操作。';}
  finally{if(active(generation)&&request===pricesGeneration){pricesWriting=false;priceButtons();$('prices-restore').disabled=selectedPrice()?.mode!=='manual';}}
}
function savePrice(event){
  event.preventDefault();if(!selectedPrice()||pricesWriting)return;
  try{
    const currency=$('prices-currency').value;if(!['CNY','USD'].includes(currency))throw new Error();
    const change={action:'override',key:selectedPrice().key,currency};
    for(const key of priceFields)change[key]=priceInput(priceField(key));
    writePrice(change);
  }catch(_){$('prices-status').textContent='请输入有效的非负单价；留空表示未知。';}
}
function saveExchange(event){
  event.preventDefault();if(pricesWriting)return;
  try{const rate=priceInput($('prices-exchange-rate'),false);if(rate<=0)throw new Error();writePrice({action:'exchange',exchange_rate_cny_per_usd:rate});}
  catch(_){$('prices-status').textContent='汇率须为大于 0 的有效数字。';}
}
function notice(text, login=false) {
  $('auth-note').replaceChildren(element('span', text)); $('auth-note').hidden = false;
  if (login) {const link = element('a', '登录工作台'); link.href = loginLocation(); $('auth-note').append(link);}
}

function frameStatus(text='', retry=false){
  $('frame-note').textContent=text;
  $('frame-retry').hidden=!retry;
}
async function openModels(reload=false){
  if(!session||current!=='models')return;
  const generation=epoch, navigation=++frameNavigation, frame=$('models-frame');
  const visible=()=>active(generation)&&navigation===frameNavigation;
  frame.hidden=true;frameStatus('正在连接模型管理…');
  try{
    if(!modelRequest){const request={};request.promise=queueModelOperation(async()=>{
      if(!active(generation))return null;const response=await api('models/login',{});return {response,result:await response.json()};
    }).finally(()=>{if(modelRequest===request)modelRequest=null;});modelRequest=request;}
    const value=await modelRequest.promise;if(!value||!active(generation))return;
    if(value.response.status===401){expireSession();return;}
    if(!value.response.ok){
      await clearModelSession();
      if(visible())frameStatus(value.result.error||'模型管理暂时无法进入。',true);
      return;
    }
    if(!visible())return;
    if(reload||!value.result.reused||!frame.getAttribute('src'))frame.src=frame.dataset.src;
    frame.hidden=false;frameStatus();
  }catch(_){if(visible())frameStatus('模型管理暂时无法进入。',true);}
}
async function openKnowledge(reload=false){
  if(!session||current!=='knowledge')return;
  const generation=epoch, navigation=++frameNavigation, frame=$('knowledge-frame');
  const visible=()=>active(generation)&&navigation===frameNavigation;
  frame.hidden=true;frameStatus('正在连接 WeKnora 知识库…');
  try{
    if(!knowledgeRequest){const request={};request.promise=(async()=>{const response=await api('knowledge/login',{});return {response,result:await response.json()};})()
      .finally(()=>{if(knowledgeRequest===request)knowledgeRequest=null;});knowledgeRequest=request;}
    const value=await knowledgeRequest.promise;if(!active(generation))return;
    if(value.response.status===401){expireSession();return;}
    if(!visible())return;
    if(!value.response.ok){frameStatus(value.result.error||'知识库暂时无法进入。',true);return;}
    installKnowledgeSession(value.result);
    const target=frame.dataset.target||frame.dataset.src;
    if(reload||frame.getAttribute('src')!==target)frame.src=target;
    frame.hidden=false;frameStatus();
  }catch(_){if(visible())frameStatus('知识库暂时无法进入。',true);}
}
function installKnowledgeSession(result){
  if(typeof result.token!=='string'||!result.token||!result.user||!result.tenant)throw new Error();
  localStorage.removeItem('weknora_selected_tenant_id');localStorage.removeItem('weknora_selected_tenant_name');
  localStorage.setItem('weknora_token',result.token);
  if(result.refresh_token)localStorage.setItem('weknora_refresh_token',result.refresh_token);else localStorage.removeItem('weknora_refresh_token');
  localStorage.setItem('weknora_user',JSON.stringify(result.user));
  localStorage.setItem('weknora_tenant',JSON.stringify({id:String(result.tenant.id),name:result.tenant.name,
    owner_id:result.user.id,created_at:result.tenant.created_at,updated_at:result.tenant.updated_at}));
  localStorage.setItem('weknora_memberships',JSON.stringify(result.memberships||[]));
}
async function refreshOverview(){
  if(!homeVisible())return;stopHomeRefresh();if(homeBackgroundRequest)return;
  const generation=epoch,request=++requestGeneration,read={};homeBackgroundRequest=read;
  try{
    const {response,result}=await readStatus('overview',read);if(!active(generation)||request!==requestGeneration||homeBackgroundRequest!==read)return;
    if(response.status===401){expireSession();return;}
    if(!response.ok)throw new Error();
    render(result);$('auth-note').hidden=true;
    if(renderBackground(result.knowledge_background))homeBackgroundSnapshot=result.knowledge_background;
    else if(homeBackgroundSnapshot)renderBackground(homeBackgroundSnapshot,'background-status',true);
  }catch(_){if(active(generation)&&request===requestGeneration&&homeBackgroundRequest===read){renderBackground(homeBackgroundSnapshot||{state:'unavailable'},'background-status',!!homeBackgroundSnapshot);if(!$('services').children.length)render({});notice('暂时无法更新服务状态，请稍后刷新。');}}
  finally{if(homeBackgroundRequest===read){homeBackgroundRequest=null;scheduleHomeRefresh();}}
}
function show(){
  let view=schedulerReceiptTarget()?'scheduler':location.hash.slice(1)||'home';if(!(view in titles))view='home';current=view;
  ++frameNavigation;frameStatus();
  $('refresh').hidden=!!session&&view==='credentials';
  $('workspace-heading').hidden=view==='credentials';
  if(view!=='home'||document.hidden)cancelHomeRefresh();else stopHomeRefresh();
  if(view!=='scheduler'||document.hidden)cancelSchedulerRefresh();else stopSchedulerRefresh();
  personaPanel?.close();if(view!=='library')knowledgePanel?.close();
  if(view!=='model-settings')modelSettingsPanel?.close();
  $('model-settings-view').hidden=!session||view!=='model-settings';
  $('home').hidden=!session||view!=='home';$('workspace').hidden=!session||['home','usage','model-settings','scheduler','library'].includes(view);$('usage-view').hidden=!session||view!=='usage';$('scheduler-view').hidden=!session||view!=='scheduler';
  $('knowledge-view').hidden=!session||view!=='library';
  $('view-title').textContent=titles[view];$('workspace-title').textContent=titles[view];$('logout').hidden=!session;
  for(const link of document.querySelectorAll('[data-view]')){if(link.dataset.view===view)link.setAttribute('aria-current','page');else link.removeAttribute('aria-current');}
  for(const name of ['credentials','knowledge','models'])$(name+'-frame').hidden=true;
  if(!session)return;
  if(view==='library')knowledgePanel?.open();
  if(view==='model-settings')modelSettingsPanel?.open();
  if(view==='people')personaPanel?.open();
  if(view==='scheduler')refreshScheduler();
  if(view==='credentials'){const frame=$('credentials-frame');if(!frame.getAttribute('src'))frame.src=frame.dataset.src;frame.hidden=false;}
  if(view==='knowledge')openKnowledge();if(view==='models')openModels();if(view==='home')refreshHome();if(view==='usage'){refreshUsage();refreshPrices();}
}
$('refresh').addEventListener('click',()=>{if(!session){syncSession();return;}if(current==='model-settings')modelSettingsPanel?.refresh();else if(current==='library')knowledgePanel?.refresh();else if(current==='people')personaPanel?.refresh();else if(current==='scheduler')refreshScheduler();else if(current==='home')refreshHome(true);else if(current==='usage'){refreshUsage(true);refreshPrices();}else if(current==='models')openModels(true);else if(current==='knowledge')openKnowledge(true);});
$('frame-retry').addEventListener('click',()=>{
  $('workspace-title').focus();
  if(current==='models')openModels(true);
  if(current==='knowledge')openKnowledge(true);
});
$('usage-period').value='30d';
$('usage-end').value=shanghaiDate(Date.now());$('usage-start').value=shanghaiDate(new Date($('usage-end').value+'T00:00:00+08:00').getTime()-29*86400000);
$('usage-period').addEventListener('change',changeUsagePeriod);$('usage-apply').addEventListener('click',()=>refreshUsage(true));
$('usage-model').addEventListener('change',()=>selectUsageModel($('usage-model').value));$('usage-model-all').addEventListener('click',()=>selectUsageModel(''));
for(const name of ['tokens','requests','cost'])$('usage-metric-'+name).addEventListener('click',()=>{usageMetric=name;renderUsageAnalysis();});
$('prices-refresh').addEventListener('click',()=>refreshPrices(true));
$('prices-form').addEventListener('input',rememberPriceDraft);
$('prices-exchange-form').addEventListener('input',()=>{++pricesSelectionGeneration;++pricesExchangeGeneration;});
$('prices-model').addEventListener('change',()=>selectPrice($('prices-model').value));
$('prices-form').addEventListener('submit',savePrice);$('prices-exchange-form').addEventListener('submit',saveExchange);
$('prices-restore').addEventListener('click',()=>{const entry=selectedPrice();if(entry)writePrice({action:'restore',key:entry.key});});
$('logout').addEventListener('click',logout);
$('maintenance-check').addEventListener('click',checkMaintenance);
function setNavigation(open) {
  $('nav-toggle').setAttribute('aria-expanded',String(open));
  $('workbench-nav').classList.toggle('is-open',open);
}
function focusPageTitle(){
  if(!session)return;
  const title=current==='credentials'?'credentials-frame':sectionTitles[current]||'workspace-title';
  $(schedulerReceiptTarget()?'scheduler-receipts-title':title).focus();
}
$('nav-toggle').addEventListener('click',()=>setNavigation($('nav-toggle').getAttribute('aria-expanded')!=='true'));
$('workbench-nav').addEventListener('click',event=>{
  const link=event.target.closest('a[data-view]');
  if(!link||event.defaultPrevented||event.ctrlKey||event.metaKey||event.altKey||event.shiftKey)return;
  setNavigation(false);
  if(link.getAttribute('href')===(location.hash||'#home'))focusPageTitle();
});
window.addEventListener('keydown',event=>{
  if(!event.defaultPrevented&&event.key==='Escape'&&$('nav-toggle').getAttribute('aria-expanded')==='true'){
    event.preventDefault();setNavigation(false);$('nav-toggle').focus();
  }
});
window.addEventListener('hashchange',()=>{setNavigation(false);show();focusPageTitle();});
window.addEventListener('pageshow',event=>{if(event.persisted)location.reload();});
$('knowledge-native-link').addEventListener('click',()=>{
  delete $('knowledge-frame').dataset.target;
  if(current==='knowledge')openKnowledge(true);
});
window.addEventListener('storage',event=>{if(event.key===authEvent||event.key===null){
  if(event.newValue?.includes(':logout:')){expireSession();return;}
  invalidate();clearModelSession();syncSession();
}});
window.addEventListener('focus',syncSession);
document.addEventListener?.('visibilitychange',()=>{
  if(document.hidden){cancelHomeRefresh();cancelSchedulerRefresh();return;}
  if(homeVisible())refreshHomeBackground();if(schedulerVisible())refreshScheduler();
});
show();syncSession();

function readStatus(path,request){
  const controller=new AbortController();let timeout,rejectRead;
  const cancelled=new Promise((_,reject)=>{rejectRead=reject;});
  request.cancel=()=>{controller.abort();rejectRead(new Error('status read cancelled'));};
  timeout=window.setTimeout?.(()=>request.cancel?.(),statusReadTimeout);
  const operation=(async()=>{
    const response=await fetch('/workbench/api/'+path,{headers:{'Content-Type':'application/json'},cache:'no-store',credentials:'same-origin',signal:controller.signal});
    return {response,result:await response.json()};
  })();
  return Promise.race([operation,cancelled]).finally(()=>{window.clearTimeout?.(timeout);request.cancel=null;});
}
function homeVisible(){return session&&current==='home'&&!document.hidden;}
function stopHomeRefresh(){if(homeBackgroundTimer!==null){window.clearTimeout?.(homeBackgroundTimer);homeBackgroundTimer=null;}}
function cancelHomeRefresh(){stopHomeRefresh();const request=homeBackgroundRequest;homeBackgroundRequest=null;request?.cancel?.();}
function cancelSchedulerRefresh(){stopSchedulerRefresh();const request=schedulerRequest;schedulerRequest=null;schedulerActivityErrorRetried=false;request?.cancel?.();}
function scheduleHomeRefresh(){
  stopHomeRefresh();
  if(homeVisible())homeBackgroundTimer=window.setTimeout?.(()=>{homeBackgroundTimer=null;refreshHomeBackground();},schedulerRefreshInterval)??null;
}
async function refreshHomeBackground(){
  if(!homeVisible())return;stopHomeRefresh();if(homeBackgroundRequest)return;
  const generation=epoch,request={};homeBackgroundRequest=request;
  try{
    const {response,result}=await readStatus('knowledge-background',request);if(!active(generation)||homeBackgroundRequest!==request)return;
    if(response.status===401){expireSession();return;}
    if(!response.ok||!renderBackground(result))throw new Error();
    homeBackgroundSnapshot=result;
  }catch(_){if(active(generation)&&homeBackgroundRequest===request)renderBackground(homeBackgroundSnapshot||{state:'unavailable'},'background-status',!!homeBackgroundSnapshot);}
  finally{if(homeBackgroundRequest===request){homeBackgroundRequest=null;scheduleHomeRefresh();}}
}
function stopSchedulerRefresh(){if(schedulerTimer!==null){window.clearTimeout?.(schedulerTimer);schedulerTimer=null;}}
function schedulerVisible(){return session&&current==='scheduler'&&!document.hidden;}
function scheduleSchedulerRefresh(delay=schedulerRefreshInterval){
  stopSchedulerRefresh();
  if(schedulerVisible())schedulerTimer=window.setTimeout?.(()=>{schedulerTimer=null;refreshScheduler();},delay)??null;
}
function schedulerTime(value){return value===null?'暂无记录':new Date(value*1000).toLocaleString('zh-CN',{hour12:false,timeZone:'Asia/Shanghai'});}
function schedulerTimestamp(value){return value===null||(Number.isFinite(value)&&value>=0&&value*1000<=8640000000000000);}
function schedulerRow(row,cells,labels){
  row.setAttribute('role','row');
  cells.forEach((cell,index)=>{
    cell.setAttribute('role','cell');
    if(labels[index])cell.dataset.label=labels[index];
  });
  row.append(...cells);
}
function healthScanSummary(result){
  const summary=result?.health_summary,nonnegative=value=>Number.isSafeInteger(value)&&value>=0;
  const selection={none:'未进行退出筛选',invalid:'退出筛选结果无效，未形成退出判断',unknown:'退出筛选结果未明，未形成退出判断',evaluated:'退出筛选已评估'};
  if(summary&&nonnegative(summary.documents_checked)&&nonnegative(summary.documents_failed)&&Object.hasOwn(selection,summary.selection)){
    return '实查 '+summary.documents_checked+' 篇 · 读取失败 '+summary.documents_failed+' 篇 · '+selection[summary.selection];
  }
  if(result?.reason==='health_retirement_selection_received_invalid')return selection.invalid;
  if(result?.reason==='health_retirement_selection_transport_unknown_ended')return selection.unknown;
  if(typeof result?.reason==='string'&&result.reason.startsWith('health_catalog_transport_unknown'))return '目录读取结果未明，未形成退出判断';
  return '';
}
function renderScheduler(value,message='调度状态尚未读取。'){
  const states={running:'调度服务运行中',stopped:'调度服务已停止',unconfigured:'调度服务尚未配置',unavailable:'调度服务暂时无法读取'};
  if(!value){$('scheduler-status').textContent=message;$('scheduler-rules').replaceChildren();$('scheduler-definitions').replaceChildren();$('scheduler-runs').replaceChildren();return;}
  if(value.schema_version!==1||!Object.hasOwn(states,value.service_state)||!Array.isArray(value.tasks)||value.tasks.length>32||value.tasks.some(t=>!t||typeof t.name!=='string'||t.scope!=='system'||!schedulerTimestamp(t.last_run_at)||!schedulerTimestamp(t.next_run_at)||!Number.isFinite(t.interval_seconds)||t.interval_seconds<=0))throw new Error();
  $('scheduler-status').textContent=states[value.service_state]+(message?' · '+message:'');
  $('scheduler-rules').replaceChildren();$('scheduler-definitions').replaceChildren();
  const taskStates={ready:'等待下次执行',waiting:'等待后续',accepted:'已受理 · 等待入队',queued:'排队中',running:'正在运行',waiting_retry:'等待重试',resume_pending:'等待恢复执行',waiting_control:'等待恢复条件',completed:'已完成',needs_attention:'待核查',paused:'已暂停',cancelled:'已取消',disabled:'已停用',stopped:'已停止',unconfigured:'尚未配置'};
  const reasons={
    maintenance_completed:'本次执行已完成',
    maintenance_completed_with_retained_work:'本轮检查已完成，个别事项等待原回执或补充依据',
    research_disposition_round_complete:'本轮处置已完成',
    health_recovery_pending:'后台正在核对并恢复',
    health_dependency_refresh_required:'正在更新来源引用',
    health_scan_completed:'本轮健康检查已完成',
    health_scan_partial:'本轮发现暂不可读取的资料或仍需处置的 Wiki 问题',
    health_read_only_after_failed_run:'本轮只读检查结束，原失败轮仍待核',
    organization_cycle_finished_with_holds:'检查完成，有项目待核',
    organization_cycle_finished_without_judgment:'本轮整理结束，有项目未形成判断',
    upgrade_public_release_found_read_only:'发现较新的公开版本，等待单独评估',
    upgrade_public_release_current_read_only:'公开版本检查未发现更新版本',
    upgrade_public_release_unavailable_read_only:'公开版本暂时无法核对',
    research_original_handler_requires_review:'原研究处置轮仍待核',
    saved_conclusions_deferred:'已保存结论仍待处理',saved_conclusions_require_review:'已保存结论需核查',
    unit_processing_requires_review:'成果处理需核查',model_request_unknown_no_resend:'模型调用回执未确认',
    model_request_unknown:'模型调用回执未确认',original_receipts_require_review:'原有回执需核查',
    rsi_original_receipt_unknown:'原请求回执待核对',rsi_local_result_pending:'工程改进的本地结果待处理',
    rsi_original_receipt_read_busy:'读取原回执时数据库繁忙',
    background_maintenance_paused:'后台维护已暂停',background_maintenance_not_enabled:'后台维护尚未启用',
    budget_or_token_plan_unavailable:'现有额度暂不可用',active_scope_owned:'正在等待相关处理完成'
  };
  const resultLabel=result=>result&&typeof result==='object'?(Object.hasOwn(reasons,result.display_reason)?reasons[result.display_reason]:
    Object.hasOwn(reasons,result.reason)?reasons[result.reason]:result.status==='completed'?'本次执行已完成':
    result.reason?'结果需核查':null):null;
  const runNumber=value=>typeof value==='string'&&/^system-run-[0-9a-f]{32}$/.test(value);
  const retryTime=value=>schedulerTimestamp(value)&&value!==null?schedulerTime(value):null;
  const itemStates={effective:'已生效',completed:'已完成',verified:'已核实',running:'处理中',queued:'排队中',pending:'等待处理',deferred:'等待恢复',blocked:'待处理',failed:'执行失败',unknown:'等待原回执',held:'待核',analysis_ended:'未形成判断',keep:'保留',absorbed:'已纳入退出流程',obsolete:'已有更新版本',healthy:'正常',skipped:'无需处理',adopted:'已采用，等待生效'};
  for(const task of value.tasks){
    const active=task.current_run,pending=task.pending_request;
    const state=task.status==='running'&&['accepted','queued','waiting_retry','needs_attention','resume_pending'].includes(active?.status)?active.status:task.status??task.state;
    const accepted=runNumber(pending?.run_id),status=accepted?'已受理 · '+(pending.status==='paused'?'暂停等待':pending.status==='needs_attention'?'待核查':'等待调度'):
      (Object.hasOwn(taskStates,state)?taskStates[state]:'状态未知');
    const latest=active?active.result:task.last_result,reason=resultLabel(latest);
    const next=state==='waiting_retry'?(retryTime(task.retry_at)||'等待调度重试'):
      state==='accepted'?'等待入队':
      state==='needs_attention'&&active?.status==='needs_attention'&&latest?.display_reason!=='rsi_local_result_pending'?'需人工核对原运行':
      state==='running'?'本次执行结束后再安排':task.next_run_at===null?'暂无计划':task.next_run_at*1000<=Date.now()?'等待调度':schedulerTime(task.next_run_at);
    const row=element('tr'),name=element('td'),statusCell=element('td'),progress=element('td',undefined,'scheduler-progress');
    name.append(element('span',task.name,'scheduler-name'));
    statusCell.append(element('span',status,'status scheduler-state-'+state));
    if(accepted){
      const scope=pending.scope==='research'?'研究参考':pending.scope==='work'?'工作知识':'';
      progress.append(element('span',[scope,'运行编号 '+pending.run_id].filter(Boolean).join(' · '),'scheduler-stage'));
    }else schedulerProgress(progress,latest,task.name,state==='running');
    schedulerRow(row,[name,statusCell,progress,element('td',next,'scheduler-updated')],['','状态','进度','下次执行']);
    $('scheduler-definitions').append(row);
    $('scheduler-rules').append(element('p',task.name+' · 状态：'+status+(reason?' · 上次结果：'+reason:'')+' · 每 '+task.interval_seconds+' 秒运行 · 上次执行 '+schedulerTime(task.last_run_at)+' · 下次执行 '+next,'footnote'));
  }
  if(!value.tasks.length&&value.service_state!=='unavailable')$('scheduler-rules').append(element('p','暂无系统任务。','footnote'));
  const runs=[...(value.runs||[])];
  for(const task of value.tasks)if(task.current_run&&!runs.some(run=>run.id===task.current_run.id))runs.unshift({...task.current_run,task_id:task.id});
  $('scheduler-runs').replaceChildren();
  for(const run of runs){
    const task=value.tasks.find(task=>task.id===run.task_id),row=element('tr'),name=element('td'),progress=element('td',undefined,'scheduler-progress');
    name.append(element('span',task?.name||'系统任务','scheduler-name'),element('span','开始 '+schedulerTime(run.created_at),'scheduler-category'));
    if(runNumber(run.id))name.append(element('span','运行编号 '+run.id,'scheduler-category'));
    const state=run.status||run.state;
    schedulerProgress(progress,run.result,task?.name||'系统任务',state==='running');
    const status=element('td');status.append(element('span',taskStates[state]||'状态待确认','status scheduler-state-'+state));
    if(state==='waiting_retry'&&retryTime(run.retry_at))status.append(element('span','预计 '+retryTime(run.retry_at),'scheduler-stage'));
    const result=element('td');
    for(const item of run.result?.items||[]){
      const itemState=item.status||item.phase;
      const action=['held','analysis_ended'].includes(itemState)?itemStates[itemState]:item.action;
      const text=(item.theme||item.title||'处理项')+' · '+(item.conclusion||action||itemStates[itemState]||reasons[item.reason]||(run.result?.status==='completed'?'本轮已完成':'结果待确认'));
      const identity=run.task_id==='engineering-rsi'&&typeof item.task_id==='string'&&/^[a-zA-Z0-9_-]{1,100}$/.test(item.task_id)?' · 原工程任务 '+item.task_id:'';
      const time=retryTime(item.retry_at);
      result.append(element('p',text+identity+(time?' · 预计重试 '+time:''),'footnote'));
    }
    if(!result.children.length)result.textContent=resultLabel(run.result)||'—';
    schedulerRow(row,[name,status,progress,result],['','状态','进度','结果']);$('scheduler-runs').append(row);
  }
  if(!runs.length){
    const recorded=Array.isArray(value.runs)&&value.service_state!=='unavailable';
    const row=element('tr'),cell=element('td',recorded?'暂无运行记录。':'运行记录暂时无法读取。','empty');
    cell.setAttribute('colspan','4');row.append(cell);$('scheduler-runs').append(row);
  }
}
function schedulerProgress(cell,result,name,running){
  const p=result?.progress,health=healthScanSummary(result);
  if(health)cell.append(element('span',health,'scheduler-stage'));
  else if(p&&Number.isFinite(p.completed)&&p.completed>=0){
    if(Number.isFinite(p.total)&&p.total>0&&p.completed<=p.total){const bar=element('progress');bar.max=p.total;bar.value=p.completed;bar.setAttribute('aria-label',name+'进度');cell.append(bar);}
    cell.append(element('span','已处理 '+p.completed+(Number.isFinite(p.total)?' / '+p.total+' 项':' 项 · 总量待确认')));
  }else cell.append(element('span',running?'执行中 · 数量待回传':'暂无可确认数量'));
  if(result?.reason?.startsWith?.('organization_')){
    const items=Array.isArray(result.items)?result.items:[];
    const holds=items.filter(item=>item?.status==='held').length;
    const ended=Number.isSafeInteger(result.ended_without_judgment)?result.ended_without_judgment:items.filter(item=>item?.status==='analysis_ended').length;
    if(holds>0||ended>0)cell.append(element('span',[holds>0?'待核 '+holds+' 组':'',ended>0?'未形成判断 '+ended+' 组':''].filter(Boolean).join(' · '),'scheduler-stage'));
  }
  const stages={queued:'排队中',running:'执行中',effective:'生效验证完成',adopted:'已采用，待生效验证',idle:'本轮无新增工作',unknown:'等待原回执核对',paused:'已暂停',disabled:'未启用',needs_policy:'等待执行配置',failed:'执行失败',completed:'本次执行已完成',health_scan_completed:'健康检查完成',bounded_round_complete:'本轮处理完成','整理完成':'整理完成','检查完成，有项目待核':'检查完成，有项目待核','本轮整理结束，有项目未形成判断':'本轮整理结束，有项目未形成判断','本轮只读检查结束，原失败轮仍待核':'本轮只读检查结束，原失败轮仍待核','健康检查完成':'健康检查完成','健康检查待恢复':'健康检查待恢复'};
  const fallback=running?'执行中':result?.status==='completed'?'本次执行已完成':result?.status==='deferred'?'等待后续处理':'阶段待确认';
  if(result?.stage){
    const label=result.display_reason==='rsi_local_result_pending'?'工程改进的本地结果待处理':stages[result.stage]||fallback;
    cell.append(element('span',label,'scheduler-stage'));
  }
  const stamp=p?.updated_at??result?.progress_at;
  if(schedulerTimestamp(stamp)&&stamp!==null)cell.append(element('span','最近进展 '+schedulerTime(stamp),'scheduler-stage'));

}
function validateSchedulerActivity(value){
  if(value===undefined)return;
  if(!value||value.schema_version!==1||typeof value.available!=='boolean')throw new Error();
  if(!value.available)return;
  const integer=n=>Number.isSafeInteger(n)&&n>=0, states=['queued','running','waiting','completed','needs_attention','paused'],checkStates=['checked','due','checking','paused','stopped','unavailable'];
  const c=value.check;
  if(!schedulerTimestamp(value.observed_at)||!c||!checkStates.includes(c.state)||typeof c.source!=='string'||!schedulerTimestamp(c.checked_at)||!schedulerTimestamp(c.next_check_at)||(c.checked_day!==null&&!/^\d{4}-\d{2}-\d{2}$/.test(c.checked_day))||(c.remaining!==null&&!integer(c.remaining))||!Array.isArray(value.items)||value.items.length>20||!integer(value.total)||!integer(value.offset)||value.limit!==20||typeof value.has_more!=='boolean'||!value.counts||states.some(s=>!integer(value.counts[s])))throw new Error();
  const ids=new Set();
  for(const t of value.items){
    if(!t||typeof t.id!=='string'||!t.id||ids.has(t.id)||typeof t.name!=='string'||typeof t.source!=='string'||typeof t.stage!=='string'||!['成果入库','模型回执'].includes(t.category)||!states.includes(t.state)||!schedulerTimestamp(t.started_at)||!schedulerTimestamp(t.updated_at)||(t.progress!==null&&(!t.progress||!integer(t.progress.completed)||!integer(t.progress.total)||t.progress.completed>t.progress.total)))throw new Error();
    ids.add(t.id);
  }
}
function modelProviderWarning(value){
  if(value?.state!=='unavailable'||!Array.isArray(value.routes))return '';
  const names={bailian:'百炼',mimo:'MiMo'}, reasons={free_tier_only_quota_exhausted:'额度用尽（仅使用免费额度）',quota_exhausted:'额度用尽',provider_rejected:'请求被拒绝（HTTP 403）',rate_limited:'请求受限（HTTP 429）'};
  const failures=value.routes.filter(route=>route?.state==='unavailable'&&typeof route.model==='string'&&Object.hasOwn(reasons,route.reason));
  return failures.length?'模型通道暂不可用：'+failures.map(route=>(Object.hasOwn(names,route.provider)?names[route.provider]:route.model)+reasons[route.reason]).join('；'):'';
}
function renderSchedulerActivity(value,message=''){
  $('scheduler-tasks').replaceChildren();$('scheduler-background-status').textContent='';
  $('scheduler-prev').disabled=true;$('scheduler-next').disabled=true;$('scheduler-page').textContent='';
  if(!value||!value.available){
    $('scheduler-background-status').textContent=(message?message+' ':'')+(value?'目录检查与执行明细暂时无法读取。':'执行明细暂不可用。');
    $('scheduler-tasks').append(element('tr',undefined,'empty'));const cell=element('td','执行明细暂不可用。');cell.setAttribute('colspan','5');$('scheduler-tasks').children[0].append(cell);return;
  }
  const c=value.check,checkStates={checked:'目录已检查',due:'目录待检查',checking:'正在检查目录',paused:'目录检查已暂停',stopped:'目录检查已停止',unavailable:'目录检查暂不可读'};
  const checked=c.checked_at===null?'暂无检查记录':(c.checked_day?c.checked_day+' ':'')+'检查时间 '+schedulerTime(c.checked_at);
  const remaining=c.remaining===null?'待入库数量暂不可读':c.remaining===0?'当前有效成果已全部接收':'仍有 '+c.remaining+' 项待入库';
  $('scheduler-background-status').textContent=(message?message+' ':'')+c.source+' · '+checkStates[c.state]+' · '+checked+' · '+(c.next_check_at===null?'下次检查时间暂不可读':'下次预计 '+schedulerTime(c.next_check_at))+' · '+remaining;
  const providerWarning=modelProviderWarning(value.model_provider);
  if(providerWarning)$('scheduler-background-status').textContent+=' · '+providerWarning;
  const states={queued:'排队中',running:'正在运行',waiting:'等待后续',completed:'已完成',needs_attention:'待核查',paused:'已暂停'};
  for(const item of value.items){
    const row=element('tr'),name=element('td'),state=element('td'),progress=element('td',undefined,'scheduler-progress');
    name.append(element('span',item.name,'scheduler-name'),element('span',item.category,'scheduler-category'));
    state.append(element('span',states[item.state],'status scheduler-state-'+item.state),element('span',item.stage,'scheduler-stage'));
    if(item.progress){if(item.progress.total>0){const bar=element('progress');bar.max=item.progress.total;bar.value=item.progress.completed;bar.setAttribute('aria-label',item.name+'进度');bar.setAttribute('aria-valuetext',item.progress.completed+' / '+item.progress.total);progress.append(bar);}progress.append(element('span',item.progress.completed+' / '+item.progress.total));}else progress.textContent='—';
    schedulerRow(row,[name,element('td',item.source),state,progress,element('td',schedulerTime(item.updated_at),'scheduler-updated')],['','来源','状态 / 阶段','进度','更新时间']);
    $('scheduler-tasks').append(row);
  }
  if(!value.items.length){const row=element('tr'),cell=element('td','暂无执行任务。','empty');cell.setAttribute('colspan','5');row.append(cell);$('scheduler-tasks').append(row);}
  $('scheduler-page').textContent='第 '+(Math.floor(value.offset/20)+1)+' 页 · 共 '+value.total+' 项';
  $('scheduler-prev').disabled=value.offset===0;$('scheduler-next').disabled=!value.has_more;
}
function schedulerPage(direction){
  if(!schedulerVisible()||!schedulerActivitySnapshot?.available)return;
  const value=schedulerActivitySnapshot,next=direction<0?Math.max(0,value.offset-20):value.offset+20;
  if(direction>0&&!value.has_more||next===value.offset)return;
  cancelSchedulerRefresh();schedulerOffset=next;refreshScheduler(true);
}
$('scheduler-prev').addEventListener('click',()=>schedulerPage(-1));
$('scheduler-next').addEventListener('click',()=>schedulerPage(1));
function schedulerReceiptTarget(){
  return /^#scheduler\?receipt=(all|model:[a-f0-9]{64})$/.exec(location.hash)?.[1]||null;
}
function renderSchedulerReceipts(value,target,message=''){
  const rows=$('scheduler-receipt-items'),status=$('scheduler-receipt-status');
  rows.replaceChildren();$('scheduler-receipt-pages').hidden=true;
  $('scheduler-receipt-prev').disabled=true;$('scheduler-receipt-next').disabled=true;
  if(!value?.available){status.textContent=message||'模型回执暂时无法读取，请稍后刷新。';return;}
  const single=target!=='all';
  const description=single?(value.items.length?(message?'原回执上次状态。':'原回执当前状态。'):'未找到这条原回执。'):
    value.total?'未确认的模型响应 '+value.total+' 条。':(message?'当时':'当前')+'没有未确认的模型响应。';
  status.textContent=[message,description].filter(Boolean).join(' ');
  for(const item of value.items){
    const row=element('tr'),task=element('td'),stage=element('td',item.stage),timing=element('td'),association=element('td');
    const label=element(single?'span':'a',item.name,single?'scheduler-name':'text-link scheduler-name');
    if(!single)label.href='#scheduler?receipt='+item.id;
    task.append(label,element('span',item.source,'scheduler-category'));
    timing.append(element('span','登记 '+schedulerTime(item.started_at),'scheduler-name'),
                  element('span','更新 '+schedulerTime(item.updated_at),'scheduler-category'));
    const receipt=element('span','回执 '+item.id.slice(6,18),'scheduler-name');receipt.title=item.id;
    association.append(receipt);
    if(item.job_id)association.append(element('span','任务 '+item.job_id,'scheduler-category'));
    if(item.event_id)association.append(element('span','事件 '+item.event_id,'scheduler-category'));
    if(single&&typeof item.execution_note==='string')stage.append(element('span',item.execution_note,'scheduler-stage'));
    schedulerRow(row,[task,stage,timing,association],['','当前状态','登记 / 更新时间','关联编号']);rows.append(row);
  }
  if(!single&&(value.offset>0||value.has_more)){
    $('scheduler-receipt-pages').hidden=false;
    $('scheduler-receipt-page').textContent='第 '+(Math.floor(value.offset/20)+1)+' 页';
    $('scheduler-receipt-prev').disabled=value.offset===0;
    $('scheduler-receipt-next').disabled=!value.has_more;
  }
}
function schedulerReceiptPage(direction){
  const view=schedulerReceiptView;
  if(view?.target!=='all'||!view.snapshot?.available)return;
  if(direction>0?!view.snapshot.has_more:view.offset===0)return;
  cancelSchedulerRefresh();view.offset=Math.max(0,view.offset+20*direction);refreshScheduler();
}
$('scheduler-receipt-prev').addEventListener('click',()=>schedulerReceiptPage(-1));
$('scheduler-receipt-next').addEventListener('click',()=>schedulerReceiptPage(1));
async function refreshSchedulerReceipts(target){
  if(schedulerReceiptView?.target!==target||schedulerReceiptView.epoch!==epoch){
    cancelSchedulerRefresh();
    const previous=target==='all'?lastReceiptList:lastReceiptDetail;
    const stored=previous?.target===target&&previous.value.offset===0?previous:null;
    schedulerReceiptView={target,epoch,offset:0,snapshot:stored?.value,readAt:stored?.readAt};
    renderSchedulerReceipts(stored?.value,target,stored?'上次读取 '+schedulerTime(stored.readAt)+'，正在更新。':'正在读取模型回执…');
    $('scheduler-receipts-title').focus();
  }
  const view=schedulerReceiptView,request={};
  stopSchedulerRefresh();if(schedulerRequest)return;
  schedulerRequest=request;
  $('scheduler-receipt-prev').disabled=true;$('scheduler-receipt-next').disabled=true;
  try{
    const {response,result}=await readStatus('scheduler?offset='+view.offset+'&receipt='+encodeURIComponent(target),request);
    if(!active(view.epoch)||schedulerRequest!==request||schedulerReceiptTarget()!==target)return;
    if(response.status===401){expireSession();return;}
    const value=result?.model_receipts,number=n=>Number.isSafeInteger(n)&&n>=0;
    if(!response.ok||value?.schema_version!==1||value.available!==true||!Array.isArray(value.items)||value.items.length>20||
        !number(value.total)||value.offset!==view.offset||typeof value.has_more!=='boolean'||value.items.some(item=>
          !item||!/^model:[a-f0-9]{64}$/.test(item.id)||(target!=='all'&&item.id!==target)||
          ![item.name,item.source,item.stage].every(text=>typeof text==='string')||
          !schedulerTimestamp(item.started_at)||!schedulerTimestamp(item.updated_at)||
          item.job_id!==null&&!/^job-[a-f0-9]{32}$/.test(item.job_id)||
          item.event_id!==null&&!/^evt-[a-f0-9]{32}$/.test(item.event_id)))throw new Error();
    view.snapshot=value;view.readAt=Number.isFinite(value.observed_at)?value.observed_at:Date.now()/1000;
    const stored={target,value,readAt:view.readAt};
    if(target==='all'){if(view.offset===0)lastReceiptList=stored;}else lastReceiptDetail=stored;
    renderSchedulerReceipts(value,target,value.stale===true?'上次读取 '+schedulerTime(view.readAt)+'，更新暂未完成。':'');
  }catch(_){if(active(view.epoch)&&schedulerRequest===request&&schedulerReceiptTarget()===target){
    view.offset=view.snapshot?.offset||0;
    renderSchedulerReceipts(view.snapshot,target,view.snapshot?'上次读取 '+schedulerTime(view.readAt)+'，更新暂未完成。':'');
  }}finally{if(schedulerRequest===request){schedulerRequest=null;scheduleSchedulerRefresh();}}
}
async function refreshScheduler(activityOnly=false){
  if(!schedulerVisible())return;
  const receipt=schedulerReceiptTarget();
  $('scheduler-receipts').hidden=!receipt;$('scheduler-task-overview').hidden=!!receipt;
  if(receipt)return refreshSchedulerReceipts(receipt);
  if(schedulerReceiptView){cancelSchedulerRefresh();schedulerReceiptView=null;}
  stopSchedulerRefresh();if(schedulerRequest)return;
  const generation=epoch,request={tasks:{},activity:{},cancel(){this.tasks.cancel?.();this.activity.cancel?.();}};
  schedulerRequest=request;
  let refreshDelay=schedulerRefreshInterval;
  const retrySoon=delay=>{refreshDelay=Math.min(refreshDelay,delay);};
  if(!schedulerSnapshot)$('scheduler-status').textContent='正在读取调度状态…';
  $('scheduler-prev').disabled=true;$('scheduler-next').disabled=true;
  const currentRead=()=>active(generation)&&schedulerRequest===request;
  const section=async(kind,query,apply,unavailable)=>{
    try{
      const {response,result}=await readStatus('scheduler?view='+kind+query,request[kind]);
      if(!currentRead())return;
      if(response.status===401){expireSession();return;}
      if(!response.ok)throw new Error();
      apply(result);
    }catch(_){if(currentRead())unavailable();}
  };
  const tasks=()=>section('tasks','',result=>{
    const value=result?.scheduler;
    if(!value||value.service_state==='unavailable'&&schedulerSnapshot)throw new Error();
    if(value.initializing===true){
      retrySoon(2000);
      renderScheduler(null,'正在等待读取任务安排…');return;
    }
    const observed=Number.isFinite(value.observed_at)?'读取于 '+schedulerTime(value.observed_at):'';
    renderScheduler(value,value.stale===true?'显示上次状态，更新暂未完成。'+(observed?' '+observed:''):observed);
    if(value&&value.service_state!=='unavailable')schedulerSnapshot=value;
  },()=>{
    renderScheduler(schedulerSnapshot||{schema_version:1,service_state:'unavailable',tasks:[]},
      schedulerSnapshot?'显示上次状态，更新暂未完成。':'请稍后刷新。');
  });
  const activityUnavailable=()=>{
    const previous=schedulerActivitySnapshot;
    renderSchedulerActivity(previous||{available:false},previous?'显示上次状态，更新暂未完成。上次读取 '+schedulerTime(previous.observed_at)+'。':'');
    schedulerOffset=schedulerActivitySnapshot?.offset||0;
  };
  const activity=()=>section('activity','&offset='+schedulerOffset,result=>{
    const value=result?.activity;
    validateSchedulerActivity(value);
    schedulerActivityErrorRetried=false;
    if(value?.refreshing===true)retrySoon(2000);
    if(Number.isInteger(value?.retry_after_ms)&&value.retry_after_ms>0&&value.retry_after_ms<=5000){
      retrySoon(Math.max(200,value.retry_after_ms));
    }
    if(value?.refreshing===true&&value.available===false){
      if(schedulerActivitySnapshot)renderSchedulerActivity(schedulerActivitySnapshot,'显示上次状态，正在更新。');
      else $('scheduler-background-status').textContent='正在读取目录与执行明细…';
      return;
    }
    if(!value?.available){activityUnavailable();return;}
    const readAt=schedulerTime(value.observed_at);
    renderSchedulerActivity(value,value.stale===true?'上次读取 '+readAt+'，更新暂未完成。':'读取于 '+readAt+'。');
    schedulerActivitySnapshot=value;schedulerOffset=value.offset;
  },()=>{
    if(!schedulerActivityErrorRetried){schedulerActivityErrorRetried=true;retrySoon(2000);}
    activityUnavailable();
  });
  try{await Promise.all(activityOnly?[activity()]:[tasks(),activity()]);}
  finally{if(schedulerRequest===request){schedulerRequest=null;scheduleSchedulerRefresh(refreshDelay);}}
}


function renderImprovement(value, stale){
  const metrics = $('improvement-metrics'), status = $('improvement-status');
  if (!metrics || !status) return;
  metrics.replaceChildren();
  const knowledge = value?.knowledge, rsi = value?.engineering;
  metrics.hidden = !knowledge || !rsi;
  if (metrics.hidden) {
    status.textContent = '暂时无法读取改进效果。';
    return;
  }
  const results = [
    ['知识用法已记录', knowledge.recorded],
    ['知识用法有帮助', knowledge.helpful ?? 0],
    ['工程已生效，效果待核', rsi.effective_unobserved],
    ['工程有帮助', rsi.helpful],
    ['工程未奏效或退步', rsi.ineffective + rsi.regression],
  ];
  for (const [label, count] of results) {
    const item = document.createElement('div');
    const name = document.createElement('dt'), number = document.createElement('dd');
    name.textContent = label;
    number.textContent = count.toLocaleString('zh-CN');
    item.append(name, number);
    metrics.append(item);
  }
  status.textContent = stale ? '显示上次读取的实际使用记录。'
    : '效果按后续使用反馈统计，记录数含历史用法。';
}

function renderBackground(value,target='background-status',stale=false){
  const node=$(target);if(!node)return false;
  if(target==='background-status')renderImprovement(value?.improvement,stale);
  const details=target==='background-status'?$('background-open'):null;
  if(details){details.href='#scheduler';details.textContent='前往调度中心 →';delete details.dataset.priority;}
  node.replaceChildren();node.title='';node.className='background-summary';node.dataset.state='unavailable';
  if(value?.state==='disabled'){node.textContent='后台维护尚未启用。';return true;}
  if(waitingForKnowledgeDatabase(value)){
    node.dataset.state=value.state;
    const reason = value.detail === 'empty_database_lock_owner_unknown'
      ? '流程数据库被空锁挡住，锁的归属待核。' : '等待本机知识流程数据库。锁的持有者信息尚未发布。';
    node.textContent=reason+' '+checked(value.checked_at);
    return true;
  }
  const p=value?.published,i=value?.issues,states={processing:'后台正在处理',waiting:'等待后续处理',completed:'暂无待同步成果。',needs_attention:'后台存在异常状态',paused:'后台维护已暂停',stopped:'后台维护已停止'};
  const number=n=>Number.isSafeInteger(n)&&n>=0;
  if(value?.schema_version!==1||!states[value.state]||!p||typeof p.available!=='boolean'||!i||i.available!==true||
     !['native_submissions','model_receipts','model_responses_invalid','source_submissions','native_processing','source_processing'].every(k=>number(i[k]))||
     p.available===true&&(![p.total,p.received,p.remaining].every(number)||p.received+p.remaining!==p.total)){
    node.textContent='成果同步进度未知，后台状态暂时无法读取，请稍后刷新。';
    if(details){details.href='#scheduler?receipt=all';details.textContent='查看模型回执 →';}
    return false;
  }
  node.dataset.state=value.state;
  const line=(text,kind)=>{const span=document.createElement('span');span.className=kind;span.textContent=text;node.append(span);};
  if(stale)line('显示上次状态，更新暂未完成。','background-detail');
  line(states[value.state],'background-activity');
  if(p.available&&p.remaining>0){
    const percent=Math.floor(p.received/p.total*100);
    const summary=document.createElement('div');summary.className='background-progress-heading';
    const label=document.createElement('span');label.className='background-progress-label';label.textContent='成果同步';
    const amount=document.createElement('span');amount.className='background-progress-amount';amount.textContent=percent+'%';
    summary.append(label,amount);node.append(summary);
    const progress=document.createElement('progress');progress.className='background-progress-bar';
    progress.max=p.total;progress.value=p.received;progress.setAttribute('aria-label','当前有效成果接收进度');
    progress.setAttribute('aria-valuetext','已接收 '+p.received+' / '+p.total+'，剩余 '+p.remaining);
    node.append(progress);
    line('当前有效成果已接收 '+p.received+' / '+p.total+' · 剩余 '+p.remaining,'background-progress');
  }else if(!p.available||value.state!=='completed'){
    line(p.available?'暂无待同步成果。':'成果同步进度未知，当前有效成果暂时无法读取。','background-progress');
  }
  const problems=[];
  if(i.native_submissions)problems.push('入库回执未确认 '+i.native_submissions);
  if(i.model_receipts){
    problems.push('模型响应未确认 '+i.model_receipts);
    if(details){
      const single=i.model_receipts===1&&/^model:[a-f0-9]{64}$/.test(i.model_receipt_id);
      details.href='#scheduler?receipt='+(single?i.model_receipt_id:'all');
      details.textContent='查看未确认回执 →';details.dataset.priority='action';
    }
  }
  if(i.model_responses_invalid)problems.push('模型响应无有效结果 '+i.model_responses_invalid);
  if(i.source_submissions)problems.push('来源提交未明 '+i.source_submissions);
  if(problems.length){
    line(problems.join(' · ')+(i.model_receipts&&problems.length===1?'。等待核对原请求的回复。':'。后台将按现有回执继续处理。'),'background-issues');
  }
  const providerWarning=modelProviderWarning(value.model_provider);
  if(providerWarning)line(providerWarning,'background-issues');
  const waiting=[];
  if(i.native_processing)waiting.push('原生处理 '+i.native_processing);
  if(i.source_processing)waiting.push('来源处理 '+i.source_processing);
  if(waiting.length)line('正在等待'+waiting.join(' · ')+'，已有文档回执。','background-detail');
  if(p.checked_at)node.title='成果目录最近核对：'+new Date(p.checked_at*1000).toLocaleString('zh-CN');
  return true;
}
