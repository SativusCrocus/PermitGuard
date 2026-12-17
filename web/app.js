'use strict';
const $=id=>document.getElementById(id);
const cases=[
 ['permit2','Batch permit','Permit2','Two token permissions expose USDC and WETH to a spender.'],
 ['bybit','Safe takeover','Safe multisig','A delegated call attempts to change control of the Safe.'],
 ['eip7702','Account delegation','EIP-7702','An unapproved delegate could act on behalf of the account.'],
 ['solana_clock','Delayed transfer','Solana','The outcome changes when the simulation advances the slot.'],
 ['safe_allow','Guarded swap','EIP-1559','Compare the token outflow with the expected return under this policy.']
];
let active=0, tab='findings', serial=0, data, redacted=false, overrides={}, engine;
const usd=n=>n.toLocaleString('en-US',{style:'currency',currency:'USD',maximumFractionDigits:2,minimumFractionDigits:0});
function element(tag,text,parent){
 const node=document.createElement(tag);node.textContent=text;parent.append(node);return node;
}
cases.forEach((c,i)=>{
 const button=element('button','',$('list'));
 element('code','0'+(i+1),button);
 element('i',c[2],element('span',c[1],button));
 button.onclick=()=>{active=i;tab='findings';run()};
});
function run(){
 $('details').hidden=true;$('result').textContent='Evaluating sample…';data=null;redacted=false;
 [...$('list').children].forEach((b,i)=>b.setAttribute('aria-pressed',i===active));
 engine.postMessage({id:++serial,type:'RUN_DEMO',payload:{demo:cases[active][0],...overrides}});
}
function fail(){
 $('status').textContent='Engine unavailable';$('details').hidden=true;
 $('result').textContent='No result. Reload to retry the local engine.';
 document.querySelectorAll('#list button,#again,#settings,#parse').forEach(b=>b.disabled=true);
}
async function init(){
 engine=new Worker('sim-worker.js');engine.onerror=fail;
 engine.onmessage=({data:m})=>{
 if(m.id==='decode'){$('output').textContent=m.ok?JSON.stringify(m.data,null,2):m.error;return}
 if(!m.ok){console.error(m.error);return fail()}
 if(m.type==='READY'){$('status').textContent='● Local WASM';run();return}
 if(m.id!==serial)return;
 data=m.data;const r=data?.receipt;
 if(!r||!['BLOCK','ALLOW'].includes(r.verdict))return fail();
 const box=$('result');box.textContent='';
 const panel=element('div','',box);panel.className='summary'+(r.verdict==='BLOCK'?' stop':'');
 const top=element('div','',panel);top.className='row';
 element('b',r.verdict,top);element('code',(active===3?'Slot ':'Block ')+r.pinned_block_or_slot.toLocaleString('en-US'),top);
 element('h2',r.blast_radius_out_usd?usd(r.blast_radius_out_usd)+' potential outflow':cases[active][1],panel);
 element('p',cases[active][3],panel);
 $('details').hidden=false;render();
 };
 const res=await fetch('permitguard_wasm.wasm');if(!res.ok)throw Error();
 engine.postMessage({type:'INIT',wasmBytes:await res.arrayBuffer()});
}
function render(){
 const r=data.receipt,box=$('content');box.textContent='';
 document.querySelectorAll('.tabs button').forEach(b=>b.setAttribute('aria-pressed',b.id===tab));
 if(tab==='findings'){
 for(const f of r.findings){
 const line=element('div','',box);element('code',f.id+'  /  '+f.code,line);element('p',f.message,line)
 }
 if(!r.findings.length)element('p','No findings for this sample. No transaction was sent.',box)
 }else if(tab==='assets'){
 for(const a of r.asset_deltas){
 const line=element('div','',box);line.className='row';element('span',a.asset,line);element('code',a.direction+'  '+usd(a.usd_value),line)
 }
 if(!r.asset_deltas.length)element('p','No asset changes recorded in the base trace. Review the findings for other risks.',box)
 }else{
 const bar=element('div','',box);bar.className='actions';
 const json=JSON.stringify(redacted?data.redacted_receipt:r,null,2);
 element('button',redacted?'Show full':'Redact',bar).onclick=()=>{redacted=!redacted;render()};
 element('button','Save JSON',bar).onclick=()=>save(json,'json');
 element('button','Save SVG',bar).onclick=()=>save(redacted?data.redacted_svg_card:data.svg_safety_card,'svg');
 const copy=element('button','Copy JSON',bar);
 copy.onclick=async()=>{try{await navigator.clipboard.writeText(json);copy.textContent='Copied'}catch{copy.textContent='Select text below'}};
 element('pre',json,box)
 }
}
function save(value,ext){
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([value],{type:ext==='svg'?'image/svg+xml':'application/json'}));
 a.download='permitguard-'+cases[active][0]+(redacted?'-redacted':'')+'.'+ext;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
}
for(const b of document.querySelectorAll('.tabs button'))b.onclick=()=>{tab=b.id;render()};
$('again').onclick=run;
const video=document.querySelector('video');
for(const [id,pane] of Object.entries({film:'watch',settings:'options',decode:'decoder'})){
 $(id).onclick=()=>{
 for(const name of ['watch','decoder','options'])$(name).hidden=name!==pane;
 $('modal').showModal();if(id==='film')video.play().catch(()=>{});
 }
}
$('modal').onclose=()=>video.pause();
$('sample').onclick=()=>$('hex').value='0x095ea7b3'+'1'.repeat(40).padStart(64,'0')+'f'.repeat(64);
$('parse').onclick=()=>{
 const payload=$('hex').value.trim();
 if(!/^0x(?:[a-f0-9]{2}){4,}$/i.test(payload)||payload.length>65538){$('output').textContent='Enter complete hex bytes starting with 0x and a four-byte selector.';return}
 engine.postMessage({id:'decode',type:'DECODE_CALLDATA',payload})
};
$('options').onsubmit=e=>{
 e.preventDefault();overrides={policy:{max_slippage_bps:+$('bps').value,hardware_2fa_admin_mode:$('admin').checked,max_agent_blast_radius_usd:50000,eip7702_delegate_allowlist:['0x75cf11467937ce3f2f357ce24ffc3dbf8fd5c226']},relay_preference:$('relay').value};
 if($('block').value)overrides.pinned_block=+$('block').value;
 $('modal').close();run();
};
init().catch(fail);
