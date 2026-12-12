/* Private test adapter: terminate HTTPS and forward only to fixed loopback ports. */
const fs=require('node:fs'), http=require('node:http'), https=require('node:https');
const [key,cert]=process.argv.slice(2);
for(const [port,target] of [[17443,17081],[18443,8081]]) {
  https.createServer({key:fs.readFileSync(key),cert:fs.readFileSync(cert)},(req,res)=>{
    const forward=http.request({hostname:'127.0.0.1',port:target,path:req.url,method:req.method,
      headers:{...req.headers,'x-forwarded-proto':'https'}}, upstream=>{
      res.writeHead(upstream.statusCode,upstream.headers); upstream.pipe(res);
    });
    forward.on('error',()=>{res.writeHead(502);res.end();});
    req.pipe(forward);
  }).listen(port,'127.0.0.1');
}
