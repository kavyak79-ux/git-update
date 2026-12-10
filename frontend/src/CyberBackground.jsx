import { useEffect, useRef } from 'react'
export default function CyberBackground(){
  const ref=useRef()
  useEffect(()=>{
    const c=ref.current,x=c.getContext('2d'),still=matchMedia('(prefers-reduced-motion: reduce)').matches
    let w,h,id,mx=0,my=0,gx=0,gy=0,moved=false
    const pts=Array.from({length:70},()=>({x:Math.random(),y:Math.random(),vx:(Math.random()-.5)*.0004,vy:(Math.random()-.5)*.0004,d:Math.random()}))
    const size=()=>{w=c.width=innerWidth;h=c.height=innerHeight;if(still)draw(0)}
    const move=e=>{if(e.pointerType==='mouse'){mx=e.clientX;my=e.clientY;moved=true}}
    function draw(t){
      if(!moved){mx=w/2+Math.sin(t/4000)*w/3;my=h/2+Math.cos(t/5000)*h/3}
      gx+=(mx-gx)*.05;gy+=(my-gy)*.05
      x.clearRect(0,0,w,h)
      const g=x.createRadialGradient(gx,gy,0,gx,gy,320);g.addColorStop(0,'#06b6d42e');g.addColorStop(1,'#3b82f600')
      x.fillStyle=g;x.fillRect(0,0,w,h)
      const P=pts.map(p=>{if(!still){p.x=(p.x+p.vx+1)%1;p.y=(p.y+p.vy+1)%1}return [p.x*w+(gx-w/2)*p.d*.04,p.y*h+(gy-h/2)*p.d*.04]})
      P.forEach(([a,b],i)=>{x.fillStyle='#06b6d4aa';x.fillRect(a,b,2,2)
        for(let j=i+1;j<P.length;j++){const n=Math.hypot(a-P[j][0],b-P[j][1]);if(n<130){x.strokeStyle=`rgba(59,130,246,${(1-n/130)*.25})`;x.beginPath();x.moveTo(a,b);x.lineTo(...P[j]);x.stroke()}}})
      if(!still)id=requestAnimationFrame(draw)
    }
    addEventListener('resize',size);if(!still)addEventListener('pointermove',move);size();if(!still)id=requestAnimationFrame(draw)
    return()=>{cancelAnimationFrame(id);removeEventListener('resize',size);removeEventListener('pointermove',move)}
  },[])
  return <canvas ref={ref} className="bg" aria-hidden="true"/>
}
