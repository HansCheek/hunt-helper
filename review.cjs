const c=require('crypto'),fs=require('fs'),assert=require('assert')
const hash=b=>c.createHash('sha256').update(b).digest('hex')
const dirs=new Set('left right front back front-left front-right back-left back-right'.split(' '))
const int=(n,a,b)=>Number.isInteger(n)&&n>=a&&n<=b
function check(body,key){
 assert(body.length<128000 && /^HH1:[A-Za-z0-9+/=]+$/.test(body))
 const b=Buffer.from(body.slice(4),'base64'),secret=c.privateDecrypt(key,b.subarray(0,384))
 assert(secret.length===64 && c.timingSafeEqual(b.subarray(-32),c.createHmac('sha256',secret.subarray(32)).update(b.subarray(0,-32)).digest()))
 const d=c.createDecipheriv('aes-256-cbc',secret.subarray(0,32),b.subarray(384,400))
 const {name,items,battleId}=JSON.parse(Buffer.concat([d.update(b.subarray(400,-32)),d.final()]).toString())
 assert(typeof name==='string' && /^[가-힣A-Za-z][가-힣A-Za-z0-9 _-]{0,23}$/.test(name) && name===name.trim() && !/\d{3}|전화|주소|카톡|연락처|계좌|비번|password/i.test(name))
 assert(Array.isArray(items)&&int(items.length,1,24))
 const seen=new Map(),ids=[]
 const out=items.map(({dir,w,h,f,p,rgb})=>{
  const count=seen.get(dir)||0
  assert(dirs.has(dir)&&count<3);seen.set(dir,count+1)
  assert(int(w,20,120)&&int(h,24,130)&&int(f,400,10000))
  assert(typeof rgb==='string'&&rgb.length===2688)
  const raw=Buffer.from(rgb,'base64')
  assert(raw.length===2016&&raw.toString('base64')===rgb)
  const colors=new Set()
  for(let i=0;i<raw.length;i+=3)colors.add(raw.readUIntBE(i,3))
  assert(colors.size>=24)
  const id=hash(raw);assert(!ids.includes(id));ids.push(id)
  assert(Array.isArray(p)&&int(p.length,48,126)&&p.length%3===0)
  let prev=-1
  for(let i=0;i<p.length;i+=3){
   const x=Array.from({length:6},(_,k)=>Math.floor((2*k+1)*w/12)-Math.floor(w/2)).indexOf(p[i])
   const y=Array.from({length:7},(_,k)=>Math.floor((2*k+1)*h/14)-Math.floor(h/2)).indexOf(p[i+1])
   assert(x>=0&&y>=0&&y*6+x>prev&&int(p[i+2],0,16777215));prev=y*6+x
  }
  return {dir,w,h,f,p,rgb}
 })
 return {name,items:out,ids:ids.sort(),battleId}
}
async function api(path,method='GET',body){
 const r=await fetch('https://api.github.com/repos/'+process.env.GITHUB_REPOSITORY+'/'+path,{method,headers:{Authorization:'Bearer '+process.env.GH_TOKEN,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined})
 if(!r.ok)throw Object.assign(Error('GitHub '+r.status),{status:r.status})
 return r.json()
}
const put=(path,data,sha)=>api('contents/'+path,'PUT',{message:'Publish approved appearance data',content:Buffer.from(data).toString('base64'),sha})
const conflict=e=>e.status===409||e.status===422

// The action's checkout can predate both a successful upload and a failed catalog write.
// Never overwrite a sample. Reuse it only when the current repository has the exact bytes.
async function ensureSample(file,data){
 const path='samples/'+file+'.json'
 async function exists(){
  let row
  try{row=await api('contents/'+path)}catch(e){if(e.status===404)return false;throw e}
  assert(row.type==='file'&&row.encoding==='base64'&&typeof row.content==='string'&&
         Buffer.from(row.content,'base64').equals(Buffer.from(data)))
  return true
 }
 if(await exists())return
 try{await put(path,data)}catch(e){
  if(!conflict(e)||!await exists())throw e
 }
}

async function bounded(url,limit){
 const r=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(10000)})
 if(!r.ok)throw Error('relay '+r.status)
 const chunks=[];let n=0
 for await(const b of r.body){n+=b.length;assert(n<=limit);chunks.push(b)}
 return Buffer.concat(chunks).toString('utf8')
}
async function inbox(){
 const lines=await bounded('https://ntfy.sh/hh-looks-7e38f661a48446a7a4b36dc451b7acbf/json?poll=1&since=3h',2000000)
 const requests=[]
 for(const line of lines.split('\n').filter(Boolean).slice(-100)){
  let m
  try{m=JSON.parse(line)}catch{continue}
  const a=m&&m.attachment
  if(!a||m.event!=='message'||a.name!=='appearance.hh1'||!Number.isFinite(a.expires)||a.expires<Date.now()/1000||
     !int(a.size,500,128000)||typeof a.url!=='string'||!/^https:\/\/ntfy\.sh\/file\/[a-zA-Z0-9_-]{6,64}(?:\.[a-zA-Z0-9]{1,8})?$/.test(a.url))continue
  try{
   const body=await bounded(a.url,128000)
   if(body.length===a.size)requests.push({body,relay:true})
  }catch{console.warn('Attachment unavailable')}
 }
 console.log('Relay attachments:',requests.length)
 return requests
}

async function catalog(){
 const index=await api('contents/catalog.json')
 const extra=await api('contents/variants.json')
 const third=await api('contents/variants3.json')
 const variants3=JSON.parse(Buffer.from(third.content,'base64'))
 const variants=JSON.parse(Buffer.from(extra.content,'base64'))
 const rows=JSON.parse(Buffer.from(index.content,'base64'))
 // Removed ids are authoritative across all catalogs and repeated relay deliveries.
 // If the list is unavailable or invalid, do not publish from a partial index.
 const deleted=await api('contents/removed.json')
 const removed=JSON.parse(Buffer.from(deleted.content,'base64'))
 assert(Array.isArray(removed)&&removed.every(row=>row&&typeof row.id==='string'&&/^[0-9a-f]{64}$/i.test(row.id)))
 const removedIds=new Set(removed.map(row=>row.id.toLowerCase()))
 assert([rows,variants,variants3].every(Array.isArray))
 return {removedIds,all:rows.concat(variants,variants3),base:[index,rows],extra:[extra,variants],third:[third,variants3]}
}

async function publish(v,state){
 const id=hash(v.ids.join(''))
 if(state.removedIds.has(id))return '등록 거절 · 관리자가 공용 목록에서 삭제한 외형은 다시 등록할 수 없습니다.'
 if(v.name==='Synthetic'||state.all.some(r=>r.id===id))return '이미 등록된 외형입니다.'
 if(v.battleId!==id){
  console.log('Missing matching battle confirmation')
  return '검수 보류 · v0.3.94 이상에서 해당 외형으로 전투에 한 번 진입한 뒤 다시 등록하세요.'
 }
 if(state.all.length>=2500)return '검수 보류 · 공용 목록이 가득 찼습니다.'
 const data=JSON.stringify({name:v.name,items:v.items})
 const file=hash(data)
 await ensureSample(file,data)
 const extended=v.items.length>8||new Set(v.items.map(x=>x.dir)).size<v.items.length
 const triple=v.items.length>16||v.items.some(item=>v.items.filter(x=>x.dir===item.dir).length>2)
 const [index,rows]=triple?state.third:extended?state.extra:state.base
 const path=triple?'variants3.json':extended?'variants.json':'catalog.json'
 const entry={name:v.name,id,file,count:v.items.length}
 const updated=await put(path,JSON.stringify(rows.concat(entry)),index.sha)
 // An unsuccessful write must not leak a rejected or uncommitted row into the next item.
 index.sha=updated.content.sha
 rows.push(entry)
 state.all.push(entry)
 return '자동 규격 검수 통과 · 공용 자료실에 등록했습니다.'
}

async function run(){
 const key=c.createPrivateKey(process.env.REVIEW_KEY)
 const probe=c.publicEncrypt(key,Buffer.alloc(64,1))
 assert(c.privateDecrypt(key,probe).equals(Buffer.alloc(64,1)))
 const test=fs.readFileSync('review-test.txt','utf8').trim()
 const demo=check(test,key)
 assert(demo.name==='Synthetic'&&demo.items.length===1)
 assert.throws(()=>check(test.slice(0,-6)+'AAAAAA',key))
 console.log('PASS synthetic client roundtrip and tamper detection')
 const list=(await api('issues?state=open&per_page=100')).filter(i=>!i.pull_request&&i.title==='HuntHelper appearance v1')
 if(process.env.GITHUB_EVENT_NAME!=='issues')list.push(...await inbox())
 let state=await catalog(),failed=0
 for(const issue of list.reverse()){
  let v
  try{v=check((issue.body||'').trim(),key)}catch{}
  let result='검수 보류 · 형식, 이름, 크기 또는 방향별 중복을 확인하세요.'
  if(v){
   try{
    try{result=await publish(v,state)}catch(e){
     if(!conflict(e))throw e
     // An admin may have changed the catalog. Recheck all guards against the new state.
     state=await catalog()
     result=await publish(v,state)
    }
   }catch(e){
    if(!issue.relay)throw e
    console.warn('Relay publication deferred',e.status||e.code||'request')
    failed++
    continue
   }
  }
  if(issue.relay){console.log('Relay submission:',result);continue}
  await api('issues/'+issue.number+'/comments','POST',{body:result})
  await api('issues/'+issue.number,'PATCH',{state:'closed'})
 }
 // Surface infrastructure failures only after all other requests have had their turn.
 if(failed)throw Object.assign(Error('Relay publication incomplete'),{code:'RELAY_DEFERRED'})
}
module.exports=check
if(require.main===module)run().catch(e=>{console.error('Review failed',e.status||e.code||'request');process.exitCode=1})
