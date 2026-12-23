import { hotp, b32encode } from "../lib/otp.js";
import { parseAny, toOtpauth, parseOtpauth } from "../lib/formats.js";
import { encodeQR } from "../lib/qr.js";
import { deriveKey, seal, unseal, randomBytes } from "../lib/crypto.js";
const te=new TextEncoder(); let fail=0; const eq=(a,b,m)=>{ if(a!==b){fail++;console.log("FAIL",m,a,"!=",b)} };
// RFC 4226
const k1=b32encode(te.encode("12345678901234567890"));
const H=["755224","287082","359152","969429","338314","254676","287922","162583","399871","520489"];
for(let i=0;i<10;i++) eq(await hotp({secret:k1,algo:"SHA1",digits:6,type:"hotp"},i),H[i],"hotp"+i);
// RFC 6238 (8 digits)
const keys={SHA1:"12345678901234567890",SHA256:"12345678901234567890123456789012",SHA512:"1234567890123456789012345678901234567890123456789012345678901234"};
const T=[[59,"94287082","46119246","90693936"],[1111111109,"07081804","68084774","25091201"],[1234567890,"89005924","91819424","93441116"],[2000000000,"69279037","90698825","38618901"],[20000000000,"65353130","77737706","47863826"]];
for(const [t,a,b,c] of T){ const ctr=Math.floor(t/30); for(const [alg,exp] of [["SHA1",a],["SHA256",b],["SHA512",c]]) eq(await hotp({secret:b32encode(te.encode(keys[alg])),algo:alg,digits:8,type:"totp"},ctr),exp,`totp ${alg} ${t}`); }
// steam (known: just shape)
const st=await hotp({secret:k1,algo:"SHA1",type:"steam"},1); eq(/^[2-9BCDFGHJKMNPQRTVWXY]{5}$/.test(st),true,"steam shape");
// otpauth roundtrip
const e=parseOtpauth("otpauth://totp/Example:you@corp?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30");
eq(e.issuer,"Example","iss"); eq(e.account,"you@corp","acc"); eq(parseOtpauth(toOtpauth(e)).secret,e.secret,"rt");
// Authenticator-extension style JSON (dummy secrets)
const auth={ "abc":{account:"me@x.com",issuer:"GitHub",secret:"JBSWY3DPEHPK3PXP",type:"totp",period:30,digits:6,algorithm:"SHA1",encrypted:false,hash:"abc",index:0,counter:0},
 "def":{account:"steam1",issuer:"Steam",secret:"JBSWY3DPEHPK3PXQ",type:"steam",encrypted:false},
 "ghi":{account:"x",issuer:"Enc",secret:"zzz",encrypted:true},
 "jkl":{account:"bnet",issuer:"Battle.net",secret:"JBSWY3DPEHPK3PXR",type:"battle",digits:8,encrypted:false},
 "mno":{account:"hex",issuer:"Hex",secret:"3132333435363738393031323334353637383930",type:"hex",encrypted:false}};
let r=parseAny(JSON.stringify(auth)); eq(r.entries.length,4,"auth json count"); eq(r.skipped.length,1,"auth skipped");
eq(r.entries.find(x=>x.issuer==="Hex").secret,k1,"hex->b32"); eq(r.entries.find(x=>x.issuer==="Steam").type,"steam","steam type");
// text list
r=parseAny("otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP\nnoise\notpauth://hotp/B:b?secret=JBSWY3DPEHPK3PXP&counter=3"); eq(r.entries.length,2,"txt list"); eq(r.entries[1].counter,3,"counter");
// Google migration: build a payload by hand: OtpParameters{1:secret bytes,2:name,3:issuer,4:1,5:1,6:2}
const enc=(f,w)=>[(f<<3)|w]; const bytesField=(f,b)=>[...enc(f,2),b.length,...b];
const p=[...bytesField(1,[...te.encode("12345678901234567890")]),...bytesField(2,[...te.encode("me@g.com")]),...bytesField(3,[...te.encode("Google")]),8*4,1,8*5,1,8*6,2];
const payload=[...bytesField(1,p)]; const b64=Buffer.from(Uint8Array.from(payload)).toString("base64");
r=parseAny("otpauth-migration://offline?data="+encodeURIComponent(b64)); eq(r.entries.length,1,"migration"); eq(r.entries[0].secret,k1,"mig secret"); eq(r.entries[0].issuer,"Google","mig issuer");
// crypto
const salt=randomBytes(16); const kk=await deriveKey("hunter22hunter",salt,1000); const box=await seal(kk,[{a:1}]); eq((await unseal(kk,box))[0].a,1,"aes");
let bad=false; try{ await unseal(await deriveKey("wrong",salt,1000),box);}catch{bad=true} eq(bad,true,"wrong key rejects");
// qr sizes
eq(encodeQR("otpauth://totp/Example:aning?secret=JBSWY3DPEHPK3PXP&issuer=Example").length>=21,true,"qr");
// sync merge
{ const { merge, stamp, snapshot, canon } = await import("../lib/merge.js");
  const K=(id,m,x={})=>({id,type:"totp",secret:"S"+id,account:id,issuer:id,used:0,counter:0,...(m?{m}:{}),...x}), V=(entries,dels=[])=>({entries,dels}), ids=v=>v.entries.map(e=>e.id).sort().join("");
  const N=1e12;
  eq(ids(merge(V([K("a"),K("b")]),V([K("a"),K("c")]),true,N)),"abc","union, old vaults without timestamps");
  eq(ids(merge(V([K("a",5)],[{id:"b",at:9}]),V([K("a",5),K("b",5)]),false,9)),"a","delete travels");
  eq(ids(merge(V([K("a",5)],[{id:"b",at:9}]),V([K("a",5),K("b",10)]),false,9)),"ab","edit after delete wins");
  let m=merge(V([K("a",9,{issuer:"new"})]),V([K("a",5,{issuer:"old",used:7,counter:4})]),true,N);
  eq(m.entries[0].issuer,"new","latest edit wins"); eq(m.entries[0].used,7,"used max"); eq(m.entries[0].counter,4,"counter max");
  m=merge(V([K("z",1,{secret:"Q",account:"q"})]),V([K("y",1,{secret:"Q",account:"q"})]),true,N); eq(m.entries.length,1,"twin joined"); eq(m.entries[0].id,"y","stable id");
  const l=[K("a"),K("b"),K("c")], s=snapshot(l); l[0].used=99; l[1].issuer="x"; const d=stamp([l[0],l[1]],s,[],50);
  eq(l[0].m,undefined,"use is not an edit"); eq(l[1].m,50,"edit stamped"); eq(JSON.stringify(d),'[{"id":"c","at":50}]',"tombstone");
  // random edits on 3 machines through one shared slot must converge
  for(let run=0;run<300;run++){ let t=1000,slot=null; const dev=[0,1,2].map(()=>({v:V([]),u:0})); let n=0;
    const syn=x=>{ if(!slot){slot=structuredClone(x);return} const r=merge(x.v,slot.v,slot.u>x.u,t); if(canon(r)!==canon(slot.v)){x.v=r;x.u=++t;slot=structuredClone(x)}else{x.v=r;x.u=slot.u} };
    for(let i=0;i<40;i++){ const x=dev[Math.random()*3|0], sn=snapshot(x.v.entries), q=Math.random(), es=x.v.entries; t++;
      if(q<.4||!es.length) es.push(K("k"+n++)); else if(q<.6) es[Math.random()*es.length|0].issuer="i"+t; else if(q<.75) es.splice(Math.random()*es.length|0,1); else if(q<.85) es.reverse();
      if(q<.85||!es.length){ x.v.dels=stamp(es,sn,x.v.dels,t); x.u=t } if(Math.random()<.4) syn(x); }
    for(let i=0;i<3;i++) dev.forEach(syn);
    eq(canon(dev[0].v),canon(dev[1].v),"converge 0/1"); eq(canon(dev[1].v),canon(dev[2].v),"converge 1/2"); }
}
console.log(fail? fail+" FAILED":"ALL PASS");
