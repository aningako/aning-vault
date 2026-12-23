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
console.log(fail? fail+" FAILED":"ALL PASS");
