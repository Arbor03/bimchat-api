import {parentPort,workerData} from 'node:worker_threads'
import {IfcAPI} from 'web-ifc'
import init from 'manifold-3d'
import {scan} from './issue-engine.mjs'
const api=new IfcAPI()
await api.Init()
const lib=await init()
lib.setup()
// Use original IFC coordinates for both models and translate the pair together
// before conversion to float32 solids, including models far from the origin.
function read(bytes,guids){
 const id=api.OpenModel(bytes,{COORDINATE_TO_ORIGIN:false})
 if(id<0)throw Error('Invalid IFC')
 const parts=new Map()
 try{
  api.StreamAllMeshes(id,mesh=>{
   const guid=api.GetLine(id,mesh.expressID)?.GlobalId?.value
   if(!guids.has(guid))return
   if(parts.has(guid)){parts.set(guid,null);return}
   const meshes=[]
   parts.set(guid,meshes)
   for(let j=0;j<mesh.geometries.size();j++){
    const g=mesh.geometries.get(j),m=g.flatTransformation
    const geo=api.GetGeometry(id,g.geometryExpressID)
    try{
     const v=api.GetVertexArray(geo.GetVertexData(),geo.GetVertexDataSize()),points=[]
     for(let i=0;i<v.length;i+=6){
      const p=[0,1,2].map(r=>m[r]*v[i]+m[r+4]*v[i+1]+m[r+8]*v[i+2]+m[r+12])
      points.push(p[0],-p[2],p[1])
     }
     const indices=api.GetIndexArray(geo.GetIndexData(),geo.GetIndexDataSize()).slice()
     if(!points.length&&!indices.length)continue
     if(!points.length||!indices.length){parts.set(guid,null);break}
     meshes.push({points,indices})
    }finally{geo.delete()}
   }
  })
  return parts
 }finally{api.CloseModel(id)}
}
const {files,pairs}=workerData
const models=files.map((buf,i)=>read(buf,new Set(pairs.map(p=>p[i]))))
parentPort.postMessage(pairs.map(pair=>{
 try{
  const origin=models[0].get(pair[0])[0].points.slice(0,3).map(x=>Math.trunc(x/100)*100)
  const rows=pair.map((g,file)=>{
   const min=[Infinity,Infinity,Infinity],max=min.map(()=>-Infinity)
   const meshes=models[file].get(g).map(m=>({indices:m.indices,points:m.points.map((p,i)=>{
    const k=i%3,x=p-origin[k];min[k]=Math.min(min[k],x);max[k]=Math.max(max[k],x);return x
   })}))
   if(!meshes.length)throw Error()
   return {file,key:String(file),meshes,min,max}
  })
  const out=scan(lib,rows)
  return out.errors.length||out.skipped?null:out.hits[0]?.volume||0
 }catch{return null}
}))

