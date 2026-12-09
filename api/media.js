import { handleUpload } from '@vercel/blob/client';
import { list, del } from '@vercel/blob';
import { createHmac, timingSafeEqual } from 'node:crypto';
const COOKIE='mh_media_session';
const sign=v=>createHmac('sha256',process.env.MH_MEDIA_SESSION_SECRET).update(v).digest('hex');
function valid(req){const raw=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1);if(!raw)return false;const [exp,sig]=raw.split('.');if(!exp||!sig||Number(exp)<Date.now())return false;const e=sign(exp);return sig.length===e.length&&timingSafeEqual(Buffer.from(sig),Buffer.from(e));}
function cookie(res,v,age){res.setHeader('Set-Cookie',`${COOKIE}=${v}; HttpOnly; Secure; SameSite=Strict; Path=/api; Max-Age=${age}`);}
export default async function handler(req,res){res.setHeader('Cache-Control','no-store');try{
if(req.method==='GET'){const {blobs}=await list({prefix:'comparativa/'});return res.status(200).json({files:blobs.map(b=>({url:b.url,pathname:b.pathname,contentType:b.contentType,size:b.size}))});}
if(req.method!=='POST')return res.status(405).json({error:'Método no permitido'});const body=req.body||{};
if(body.action==='login'){const a=Buffer.from(String(body.password||'')),b=Buffer.from(process.env.MH_MEDIA_ADMIN_PASSWORD||'');if(!b.length||a.length!==b.length||!timingSafeEqual(a,b))return res.status(401).json({error:'Contraseña incorrecta'});const exp=String(Date.now()+43200000);cookie(res,`${exp}.${sign(exp)}`,43200);return res.status(200).json({ok:true});}
if(body.action==='logout'){cookie(res,'',0);return res.status(200).json({ok:true});}
if(body.action==='delete'){if(!valid(req))return res.status(401).json({error:'Inicia sesión'});const url=String(body.url||'');if(!url.startsWith('https://')||!url.includes('.public.blob.vercel-storage.com/comparativa/'))return res.status(400).json({error:'Archivo no válido'});await del(url);return res.status(200).json({ok:true});}
const out=await handleUpload({body,request:req,onBeforeGenerateToken:async(path)=>{if(!valid(req))throw Error('No autorizado');if(!path.startsWith('comparativa/'))throw Error('Ruta no válida');return{allowedContentTypes:['image/jpeg','image/png','image/webp','image/avif','video/mp4','video/webm','video/quicktime'],addRandomSuffix:true,maximumSizeInBytes:250*1024*1024};},onUploadCompleted:async({blob})=>console.log('MH media uploaded',blob.pathname)});return res.status(200).json(out);
}catch(e){console.error('MH media API',e);return res.status(400).json({error:e.message||'Error'});}}
