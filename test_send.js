const { default: makeWASocket, useMultiFileAuthState } = require('@whiskeysockets/baileys');
const pino = require('pino');
const path = require('path');
async function testSend() {
const { state } = await useMultiFileAuthState(path.join(__dirname, 'wa_gateway/auth_info_baileys'));
const sock = makeWASocket({ auth: state, logger: pino({ level: 'silent' }) });
sock.ev.on('connection.update', async (update) => {
if (update.connection === 'open') {
console.log('Connected! Sending test message...');
try {
await sock.sendMessage('6281236405859@s.whatsapp.net', { text: 'PING! Tes dari server lokal.' });
console.log('Test message sent successfully.');
setTimeout(() => process.exit(0), 2000);
} catch(e) { console.error('Error sending:', e); process.exit(1); }
}
});
}
testSend();
