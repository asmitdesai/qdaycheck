const fs = require('fs');
require('https').createServer(
  { key: fs.readFileSync('/c/key.pem'), cert: fs.readFileSync('/c/cert.pem') },
  (req, res) => res.end('ok\n')
).listen(8443, () => console.log('listening'));
