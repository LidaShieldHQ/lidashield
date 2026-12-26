(()=>{
const get=(s,k)=>{try{return s.getItem(k)}catch{return null}},put=(s,k,v)=>{try{s.setItem(k,v)}catch{}};
const BG=.7,LOUD=2.2,why=new Set(),buf={},btn=document.getElementById('mute'),loader=document.getElementById('loader');
let muted=get(localStorage,'ls-muted')==='1',ctx,mix,dry,send,level,amb;
const to=(p,v,t=.2,d=0)=>{const n=ctx.currentTime;p.cancelScheduledValues(n);p.setValueAtTime(p.value,n);p.setTargetAtTime(v,n+d,t)};
try{
 ctx=new (window.AudioContext||window.webkitAudioContext)();
 mix=ctx.createGain();dry=ctx.createGain();send=ctx.createGain();level=ctx.createGain();send.gain.value=0;level.gain.value=0;
 // soft 1.8 s reverb, used only while a sound is leaving
 const len=ctx.sampleRate*1.8,ir=ctx.createBuffer(2,len,ctx.sampleRate);
 for(let c=0;c<2;c++){const d=ir.getChannelData(c);for(let i=0;i<len;i++)d[i]=(Math.random()*2-1)*Math.pow(1-i/len,3)*.25}
 const verb=ctx.createConvolver(),wet=ctx.createGain();verb.buffer=ir;wet.gain.value=.45;
 mix.connect(dry).connect(ctx.destination);mix.connect(send).connect(verb).connect(wet).connect(ctx.destination);
 amb=new Audio();amb.preload='none';amb.src='/static/LidaShield_EagleAmbience.wav';amb.loop=true;amb.currentTime=+get(sessionStorage,'ls-time')||0;
 ctx.createMediaElementSource(amb).connect(level).connect(mix);
 for(const [k,f] of [['click','Lidashield_click'],['next','Lidashield_clicknextpage']])fetch(`/static/${f}.wav`).then(r=>r.arrayBuffer()).then(a=>ctx.decodeAudioData(a)).then(b=>buf[k]=b).catch(()=>{});
}catch{ctx=null}
function start(){if(!ctx||muted)return;ctx.resume();amb.play().then(()=>to(level.gain,why.size?LOUD:BG,.5)).catch(()=>{})}
function play(k){if(!ctx||muted||!buf[k])return;const s=ctx.createBufferSource();s.buffer=buf[k];const g=ctx.createGain();g.gain.value=1.5;s.connect(g).connect(mix);s.start()}
function swell(name,on){
 on?why.add(name):why.delete(name);if(name==='eagle')document.querySelector('.bird')?.classList.toggle('shine',on);if(!ctx||muted)return;
 if(why.size){to(send.gain,0);to(level.gain,LOUD,.25)}
 else{to(send.gain,.6,.05);to(level.gain,BG,.45,.1);send.gain.setTargetAtTime(0,ctx.currentTime+1.2,.3)}
}
let shownAt=loader.classList.contains('show')?Date.now():0,hideT;
window.loading=on=>{clearTimeout(hideT);const up=loader.classList.contains('show');
 if(on){if(!up)shownAt=Date.now();loader.classList.add('show');swell('load',true)}
 else if(up)hideT=setTimeout(()=>{loader.classList.remove('show');swell('load',false)},Math.max(0,800-(Date.now()-shownAt)))};
if(shownAt)swell('load',true);
addEventListener('DOMContentLoaded',()=>loading(false));
function paint(){btn.classList.toggle('off',muted);btn.setAttribute('aria-pressed',muted);btn.classList.toggle('hint',!muted&&!!ctx&&ctx.state!=='running');btn.title=btn.ariaLabel=muted?'Turn sound on':'Mute sound'}
btn.onclick=()=>{muted=!muted;put(localStorage,'ls-muted',muted?'1':'0');paint();if(!ctx)return;
 if(muted){to(send.gain,.7,.03);to(dry.gain,0,.12);to(mix.gain,0,.2,.1);setTimeout(()=>muted&&amb.pause(),2500)}
 else{to(send.gain,0,.05);to(dry.gain,1,.2);to(mix.gain,1,.2);start()}};
['pointerdown','keydown'].forEach(e=>addEventListener(e,start,{capture:true}));
document.querySelectorAll('[data-eagle]').forEach(el=>{
 const on=()=>{start();swell('eagle',true)},off=()=>swell('eagle',false);
 el.onpointerenter=e=>e.pointerType!=='touch'&&on();el.onpointerleave=e=>e.pointerType!=='touch'&&off();
 if(el.tagName==='BUTTON'){el.onfocus=on;el.onblur=off;el.onclick=e=>{on();e.pointerType!=='mouse'&&setTimeout(off,4000)}}
});
addEventListener('click',e=>{
 const t=e.target.closest('a,button,select,input[type=checkbox]');if(!t||t===btn||t.classList.contains('eagle'))return;
 const page=t.tagName==='A'&&t.origin===location.origin&&!t.hash&&!t.target&&!(e.ctrlKey||e.metaKey||e.shiftKey||e.button);
 if(!page)return play('click');
 e.preventDefault();play('next');if(ctx&&!muted)to(level.gain,0,.07);
 setTimeout(()=>{location.href=t.href;setTimeout(()=>loading(true),600)},muted?0:240);
});
addEventListener('pagehide',()=>amb&&put(sessionStorage,'ls-time',amb.currentTime));
addEventListener('pageshow',e=>{if(e.persisted){loading(false);start()}});
if(ctx)ctx.onstatechange=paint;
paint();start();
})();
