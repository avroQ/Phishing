const express = require('express');
const https = require('https');
const fs = require('fs');
const path = require('path');

  

const app = express();
app.use(express.static(path.join(__dirname)));

  

// Перенаправляем API-запросы на легитимный сервер (имитация обратного прокси)

app.all('/register', (req, res) => res.redirect(307, 'https://localhost:3000/register'));
app.all('/auth/*', (req, res) => res.redirect(307, 'https://localhost:3000' + req.url));

  

const server = https.createServer({

  key: fs.readFileSync(path.join(__dirname, 'certs', 'localhost.key')),
  cert: fs.readFileSync(path.join(__dirname, 'certs', 'localhost.crt')),

}, app);

server.listen(4000, () => console.log('Phishing server: https://localhost:4000'));