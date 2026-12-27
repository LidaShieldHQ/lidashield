(()=>{
const get=(s,k)=>{try{return s.getItem(k)}catch{return null}},put=(s,k,v)=>{try{s.setItem(k,v)}catch{}};
// BG: site ambience (never restarts between pages). EAGLE: only for eagle hover and loading.
const BG=.18,EAGLE=2.2,why=new Set(),buf={},$id=i=>document.getElementById(i),btn=$id('mute'),loader=$id('loader');
let muted=get(localStorage,'ls-muted')==='1',ctx,mix,dry,send,eg,eSend,bg,eagle,hideT,stopT,siteCode,clickVerb;
const to=(p,v,t=.2,d=0)=>{const n=ctx.currentTime;p.cancelScheduledValues(n);p.setValueAtTime(p.value,n);p.setTargetAtTime(v,n+d,t)};
try{
 ctx=new (window.AudioContext||window.webkitAudioContext)();
 const gain=v=>{const g=ctx.createGain();g.gain.value=v;return g};
 mix=gain(1);dry=gain(1);send=gain(0);eg=gain(0);eSend=gain(0);
 const len=ctx.sampleRate*1.8,ir=ctx.createBuffer(2,len,ctx.sampleRate);
 for(let c=0;c<2;c++){const d=ir.getChannelData(c);for(let i=0;i<len;i++)d[i]=(Math.random()*2-1)*Math.pow(1-i/len,3)*.25}
 const verb=ctx.createConvolver(),wet=gain(.45);verb.buffer=ir;verb.connect(wet).connect(ctx.destination);
 // click reverb: a warm 1.4 s tail at a set level (no auto-normalising, which made it almost silent)
 const cn=ctx.sampleRate*1.4|0,cir=ctx.createBuffer(2,cn,ctx.sampleRate);
 for(let c=0;c<2;c++){const d=cir.getChannelData(c);let y=0;for(let i=0;i<cn;i++){y+=.35*(Math.random()*2-1-y);d[i]=y*Math.exp(-6*i/cn)}}
 clickVerb=ctx.createConvolver();clickVerb.normalize=false;clickVerb.buffer=cir;clickVerb.connect(gain(.0178)).connect(dry);
 mix.connect(dry).connect(ctx.destination);mix.connect(send).connect(verb);eg.connect(mix);eg.connect(eSend).connect(verb);
 const track=(file,out)=>{const a=new Audio('/static/'+file);a.loop=true;ctx.createMediaElementSource(a).connect(out);return a};
 const bgOut=gain(BG);bg=new Audio('/static/LidaShield_Ambience.mp3');bg.loop=true;ctx.createMediaElementSource(bg).connect(bgOut).connect(mix);
 eagle=track('LidaShield_EagleAmbience.wav',eg);
 const at=+get(sessionStorage,'ls-time')||0;bg.addEventListener('loadedmetadata',()=>bg.currentTime=at,{once:true});
 for(const [k,f] of [['click','Lidashield_click'],['next','Lidashield_clicknextpage']])fetch(`/static/${f}.wav`).then(r=>r.arrayBuffer()).then(a=>ctx.decodeAudioData(a)).then(b=>buf[k]=b).catch(()=>{});
}catch{ctx=null}
function paint(){btn.classList.toggle('off',muted);btn.classList.toggle('hint',!muted&&!!ctx&&ctx.state!=='running');btn.setAttribute('aria-pressed',muted);btn.title=btn.ariaLabel=muted?'Turn sound on':'Mute sound'}
function start(){if(!ctx||muted)return;ctx.resume();if(bg.paused)bg.play().catch(()=>{});if(why.size&&eagle.paused)swell()}
function play(k){if(!ctx||muted||!buf[k])return;const s=ctx.createBufferSource(),g=ctx.createGain();s.buffer=buf[k];const end=ctx.currentTime+s.buffer.duration;const v=k==='next'?.42:1;g.gain.value=v;g.gain.setValueAtTime(v,end-.08);g.gain.linearRampToValueAtTime(0,end);s.connect(g).connect(mix);g.connect(clickVerb);s.start()}
function swell(name,on){
 if(name){on?why.add(name):why.delete(name)}
 if(name==='eagle')document.querySelector('.bird')?.classList.toggle('shine',on);
 if(!ctx||muted)return;clearTimeout(stopT);
 if(why.size){to(eSend.gain,0,.05);to(eg.gain,EAGLE,.2);eagle.play().catch(()=>{})}
 else if(!eagle.paused){to(eSend.gain,.8,.05);to(eg.gain,0,.35,.1);stopT=setTimeout(()=>{eagle.pause();eagle.currentTime=0;eSend.gain.value=0},2200)}
}
let shownAt=loader.classList.contains('show')?Date.now():0;
window.loading=on=>{clearTimeout(hideT);const up=loader.classList.contains('show');
 if(on){if(!up)shownAt=Date.now();loader.classList.add('show');swell('load',true)}
 else if(up)hideT=setTimeout(()=>{loader.classList.remove('show');swell('load',false)},Math.max(0,800-(Date.now()-shownAt)))};
if(shownAt)swell('load',true);
addEventListener('DOMContentLoaded',()=>loading(false));
btn.onclick=()=>{muted=!muted;put(localStorage,'ls-muted',muted?'1':'0');paint();if(!ctx)return;
 if(muted){to(send.gain,.7,.03);to(dry.gain,0,.12);to(mix.gain,0,.2,.1);setTimeout(()=>{if(muted){bg.pause();eagle.pause()}},2500)}
 else{to(send.gain,0,.05);to(dry.gain,1,.2);to(mix.gain,1,.2);start()}};
['pointerdown','keydown'].forEach(e=>addEventListener(e,start,{capture:true}));

// eagle hover, focus and tap (works after page swaps too)
const bird=e=>e.target.closest?.('[data-eagle]');
addEventListener('pointerover',e=>bird(e)&&e.pointerType!=='touch'&&swell('eagle',true));
addEventListener('pointerout',e=>bird(e)&&e.pointerType!=='touch'&&swell('eagle',false));
addEventListener('focusin',e=>bird(e)&&swell('eagle',true));
addEventListener('focusout',e=>bird(e)&&swell('eagle',false));

// change pages without reloading, so the ambience keeps playing
fetch('/static/site.js').then(r=>r.ok?r.text():null).then(t=>siteCode=t);
let current=location.pathname;
async function go(url,push){
 const t=setTimeout(()=>loading(true),500);
 try{
  const r=await fetch(url,{redirect:'manual'});
  const d=r.ok&&new DOMParser().parseFromString(await r.text(),'text/html'),m=d&&d.querySelector('main');
  if(!m||!siteCode)throw 0;
  if(push)history.pushState(null,'',url);
  current=location.pathname;swell('eagle',false);
  document.title=d.title;document.body.dataset.p=d.body.dataset.p;
  document.querySelector('main').replaceWith(m);mark();
  scrollTo(0,0);new Function(siteCode)();
 }catch{location.href=url}
 finally{clearTimeout(t);loading(false)}
}
addEventListener('popstate',()=>location.pathname!==current&&go(location.href,false));
addEventListener('click',e=>{
 const t=e.target.closest('a,button,select,input[type=checkbox]');if(!t||t===btn)return;
 if(t.hasAttribute('data-eagle')){swell('eagle',true);if(e.pointerType==='touch')setTimeout(()=>swell('eagle',false),4000);return}
 const page=t.tagName==='A'&&t.origin===location.origin&&!t.hash&&!t.target&&!/^\/(login|logout|static|admin)/.test(t.pathname)&&!(e.ctrlKey||e.metaKey||e.shiftKey||e.button);
 if(!page)return play('click');
 e.preventDefault();play('next');go(t.href,true);
});
addEventListener('pagehide',()=>bg&&put(sessionStorage,'ls-time',bg.currentTime));
addEventListener('pageshow',e=>{if(e.persisted){loading(false);start()}});
// joined menu bars: the highlight glides to what you point at, then back to the current page
const bars=[...document.querySelectorAll('.bar')];
function glide(bar,a=bar.querySelector('a.on')){
 const g=bar.querySelector('.glide');bar.querySelectorAll('a').forEach(x=>x.classList.toggle('lit',x===a));
 if(!a){g.style.opacity=0;return}
 Object.assign(g.style,{left:a.offsetLeft+'px',top:a.offsetTop+'px',width:a.offsetWidth+'px',height:a.offsetHeight+'px',opacity:1});
}
function mark(){bars.forEach(b=>{b.querySelectorAll('a').forEach(a=>a.classList.toggle('on',a.pathname===location.pathname));glide(b)})}
bars.forEach(b=>{const g=document.createElement('span');g.className='glide';b.prepend(g);b.classList.add('js');
 const over=e=>{const a=e.target.closest('a');if(a)glide(b,a)};
 b.addEventListener('pointerover',over);b.addEventListener('focusin',over);
 b.addEventListener('pointerleave',()=>glide(b));b.addEventListener('focusout',()=>glide(b));
 requestAnimationFrame(()=>requestAnimationFrame(()=>g.classList.add('go')))});
mark();document.fonts?.ready.then(mark);addEventListener('resize',mark);
// top menu slides down on arrival; bottom menu slides up each time you scroll to it
if(!matchMedia('(prefers-reduced-motion:reduce)').matches){
 const slide=(el,y,delay=0)=>el?.animate([{transform:`translateY(${y}px)`,opacity:0},{transform:'none',opacity:1}],{duration:900,delay,easing:'cubic-bezier(.22,1,.36,1)',fill:'backwards'});
 slide(document.querySelector('nav .brand'),-30);slide(document.querySelector('nav .bar'),-30,120);
 const foot=document.querySelector('footer');
 new IntersectionObserver(([e])=>{if(e.isIntersecting){slide(foot.querySelector('.fb'),34);slide(foot.querySelector('.bar'),34,120)}},{threshold:.2}).observe(foot);
}
if(ctx)ctx.onstatechange=paint;
paint();start();
})();
