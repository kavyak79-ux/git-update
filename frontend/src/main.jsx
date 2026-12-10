import { createRoot } from 'react-dom/client'
import { useEffect, useState } from 'react'
import { BrowserRouter, Routes, Route, Link, Navigate, useNavigate, useParams, useLocation } from 'react-router-dom'
import CyberBackground from './CyberBackground'
import './styles.css'

async function api(path,opts={}){
  const csrf=document.cookie.match(/csrf_access_token=([^;]+)/)?.[1]
  const r=await fetch('/api'+path,{...opts,headers:{...(csrf&&{'X-CSRF-TOKEN':csrf}),...(typeof opts.body==='string'&&{'Content-Type':'application/json'})}})
  if(!r.ok) throw new Error((await r.json().catch(()=>({}))).error||'Please sign in again.')
  return r.headers.get('content-type')?.includes('json')&&!r.headers.get('content-disposition')?r.json():r.blob()
}
let original // kept in this tab only, for redaction

function Landing(){return <main className="hero"><h1>Know what you reveal. Protect what matters.</h1><p>Scan your documents, find exposed personal information and make a protected copy.</p><Link className="btn" to="/register">Start free scan</Link> <Link to="/login">Log in</Link></main>}

function Auth({reg,setUser}){
  const [f,setF]=useState({full_name:'',email:'',password:'',confirm:''}),[e,setE]=useState(''),[show,setShow]=useState(false),go=useNavigate()
  const field=(k,label,type)=><label>{label}<input required type={type} value={f[k]} onChange={v=>setF({...f,[k]:v.target.value})}/></label>
  const submit=async v=>{v.preventDefault();setE('')
    if(reg&&f.password!==f.confirm) return setE('The passwords do not match.')
    try{const d=await api(`/auth/${reg?'register':'login'}`,{method:'POST',body:JSON.stringify(f)});setUser(d.user);go('/scan')}catch(x){setE(x.message)}}
  const strength=[/.{8}/,/[A-Z]/,/\d/,/\W/].filter(r=>r.test(f.password)).length
  return <form className="card narrow" onSubmit={submit}><h2>{reg?'Create account':'Log in'}</h2>
    {reg&&field('full_name','Full name','text')}{field('email','Email','email')}{field('password','Password',show?'text':'password')}
    {reg&&<><meter max="4" value={strength} aria-label="Password strength"/>{field('confirm','Confirm password',show?'text':'password')}</>}
    <button type="button" className="ghost" onClick={()=>setShow(!show)}>{show?'Hide':'Show'} password</button>
    <p className="error" role="alert">{e}</p><button className="btn">{reg?'Register':'Log in'}</button>
    <Link to={reg?'/login':'/register'}>{reg?'I have an account':'Create an account'}</Link></form>
}

function Scan(){
  const [file,setFile]=useState(),[text,setText]=useState(''),[context,setContext]=useState('public'),[busy,setBusy]=useState(false),[e,setE]=useState(''),go=useNavigate()
  const start=async()=>{
    const f=file||(text.trim()&&new File([text],'pasted.txt'))
    if(!f) return setE('Choose a file or paste some text.')
    if(f.size>10*1024*1024) return setE('Files must be 10 MB or smaller.')
    const body=new FormData();body.append('file',f);body.append('context',context);setBusy(true);setE('')
    try{const d=await api('/scans/analyze',{method:'POST',body});original=f;go('/results/'+d.scan_id)}catch(x){setE(x.message);setBusy(false)}}
  return <section className="card"><h2>Upload and scan</h2>
    <label className="drop" onDragOver={v=>v.preventDefault()} onDrop={v=>{v.preventDefault();setFile(v.dataTransfer.files[0])}}>{file?`${file.name} (${(file.size/1024).toFixed(0)} KB)`:'Drop a PDF, DOCX, TXT or image here, or browse'}<input type="file" accept=".pdf,.docx,.txt,.png,.jpg,.jpeg" onChange={v=>setFile(v.target.files[0])}/></label>
    {file?<button className="ghost" onClick={()=>setFile()}>Remove file</button>:<label>Or paste text<textarea rows="6" value={text} onChange={v=>setText(v.target.value)}/></label>}
    <label>Where will you share it?<select value={context} onChange={v=>setContext(v.target.value)}><option value="public">Publicly online</option><option value="recruiter">With recruiters or employers</option><option value="limited">With a limited group</option><option value="private">Private storage</option></select></label>
    <p className="error" role="alert">{e}</p><button className="btn" disabled={busy} onClick={start}>{busy?'Uploading and analyzing…':'Start privacy scan'}</button></section>
}

function Results(){
  const {id}=useParams(),[s,setS]=useState(),[sel,setSel]=useState([]),[file,setFile]=useState(original),[e,setE]=useState('')
  useEffect(()=>{api(`/scans/${id}/results`).then(setS).catch(x=>setE(x.message))},[id])
  if(!s) return <p className="card">{e||'Loading results…'}</p>
  const protect=async()=>{
    if(!file) return setE('Choose the original file again.')
    if(!confirm(`Redact ${sel.length} selected item(s) in a new copy?`)) return
    const body=new FormData();body.append('file',file);sel.forEach(i=>body.append('ids',i));setE('')
    try{const url=URL.createObjectURL(await api(`/scans/${id}/redact`,{method:'POST',body}));Object.assign(document.createElement('a'),{href:url,download:'protected.'+s.document_type}).click()}catch(x){setE(x.message)}}
  return <><section className="card"><h2 className={s.risk_level}>{s.risk_score}/100, {s.risk_level} exposure</h2><p>A guide to exposure, not a probability of identity theft. Detection can miss items or flag wrong ones, so review your document.</p></section>
    <section className="card scroll"><h3>Detected information</h3>{s.findings.length?<table><thead><tr><th>Redact</th><th>Category</th><th>Value</th><th>Confidence</th><th>Risk</th></tr></thead><tbody>{s.findings.map(f=><tr key={f.id}><td><input type="checkbox" aria-label={'Redact '+f.category} checked={sel.includes(f.id)} onChange={()=>setSel(sel.includes(f.id)?sel.filter(i=>i!==f.id):[...sel,f.id])}/></td><td>{f.category}</td><td>{f.masked_value}</td><td>{Math.round(f.confidence*100)}%{f.confidence<.7&&' (uncertain)'}</td><td className={f.risk_level}>{f.risk_level}</td></tr>)}</tbody></table>:<p>No personal information was detected.</p>}</section>
    <section className="card"><h3>Recommendations</h3><ul>{s.recommendations.map(r=><li key={r.id}><b className={r.priority}>{r.priority}</b> {r.recommendation_text}</li>)}</ul>
    {!original&&<label>Original file<input type="file" onChange={v=>setFile(v.target.files[0])}/></label>}
    <p className="error">{e}</p><button className="btn" disabled={!sel.length} onClick={protect}>Download protected copy</button></section></>
}

function History(){
  const [rows,setRows]=useState([]),[q,setQ]=useState(''),[e,setE]=useState('')
  const load=()=>api('/history').then(setRows).catch(x=>setE(x.message))
  useEffect(()=>{load()},[])
  const shown=rows.filter(r=>`${r.id} ${r.document_name} ${r.risk_level} ${r.created_at}`.toLowerCase().includes(q.toLowerCase()))
  return <section className="card"><h2>Scan history</h2><input placeholder="Search by ID, name, risk or date" value={q} onChange={v=>setQ(v.target.value)}/><p className="error">{e}</p>
    {!shown.length&&<p>No scans to show. <Link to="/scan">Scan a document</Link></p>}
    {shown.map(r=><p key={r.id}>#{r.id} {r.document_name}, <span className={r.risk_level}>{r.risk_score} {r.risk_level}</span> <Link to={'/results/'+r.id}>View results</Link> <button className="ghost" onClick={()=>confirm('Delete this scan?')&&api('/history/'+r.id,{method:'DELETE'}).then(load).catch(x=>setE(x.message))}>Delete scan</button></p>)}</section>
}

function App(){
  const [user,setUser]=useState(),path=useLocation().pathname,go=useNavigate()
  useEffect(()=>{api('/auth/me').then(d=>setUser(d.user)).catch(()=>setUser(null))},[path])
  const guard=el=>user===undefined?null:user?el:<Navigate to="/login"/>
  return <><CyberBackground/>
    <nav><Link to="/">🛡 PrivacyGuard</Link>{user&&<><span>Welcome, {user.full_name}</span><Link to="/scan">Upload and scan</Link><Link to="/history">Scan history</Link><button className="ghost" onClick={async()=>{await api('/auth/logout',{method:'POST'});original=undefined;setUser(null);go('/')}}>Logout</button></>}</nav>
    <Routes><Route path="/" element={<Landing/>}/><Route path="/login" element={<Auth key="l" setUser={setUser}/>}/><Route path="/register" element={<Auth key="r" reg setUser={setUser}/>}/>
      <Route path="/scan" element={guard(<Scan/>)}/><Route path="/history" element={guard(<History/>)}/><Route path="/results/:id" element={guard(<Results/>)}/></Routes></>
}
createRoot(document.getElementById('root')).render(<BrowserRouter><App/></BrowserRouter>)
