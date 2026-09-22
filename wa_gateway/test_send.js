const pino = require('pino');
const path = require('path');
async function testSend() {
    const baileys = await import('@whiskeysockets/baileys');
    const { default: makeWASocket, useMultiFileAuthState, jidNormalizedUser } = baileys;
    const { state } = await useMultiFileAuthState(path.join(__dirname, 'auth_info_baileys'));
    const sock = makeWASocket({ 
        auth: state, 
        logger: pino({ level: 'warn' }),
        markOnlineOnConnect: false,
        getMessage: async (key) => {
            console.log(`[getMessage] Requested key: ${key.id}`);
            return undefined;
        }
    });
    
    sock.ev.on('connection.update', async (update) => {
        if (update.connection === 'open') {
            console.log('Connected!');
            console.log('Bot JID:', sock.user.id);
            console.log('Bot JID (normalized):', jidNormalizedUser(sock.user.id));
            
            // Test 1: Send to self-chat
            console.log('\n--- Test 1: Self-Chat ---');
            const selfJid = jidNormalizedUser(sock.user.id);
            try {
                const result = await sock.sendMessage(selfJid, { text: 'PING! Tes self-chat dari server lokal.' });
                console.log('Self-chat result:', JSON.stringify(result?.key || 'null'));
            } catch(e) { 
                console.error('Self-chat error:', e.message); 
            }

            // Test 2: Send to specific number (if provided via CLI)
            const targetNumber = process.argv[2];
            if (targetNumber) {
                console.log(`\n--- Test 2: Send to ${targetNumber} ---`);
                const targetJid = `${targetNumber}@s.whatsapp.net`;
                try {
                    const result = await sock.sendMessage(targetJid, { text: 'PING! Tes dari server lokal.' });
                    console.log('Send result:', JSON.stringify(result?.key || 'null'));
                } catch(e) { 
                    console.error('Send error:', e.message); 
                }
            } else {
                console.log('\nTip: Jalankan dengan nomor untuk tes kirim: node test_send.js 628xxxxx');
            }

            // Monitor delivery status
            sock.ev.on('messages.update', (updates) => {
                for (const upd of updates) {
                    const statusNames = { 1: 'PENDING', 2: 'SERVER_ACK', 3: 'DELIVERED', 4: 'READ' };
                    if (upd.update?.status) {
                        console.log(`📨 Message ${upd.key.id?.substring(0, 8)}... → ${statusNames[upd.update.status] || upd.update.status}`);
                    }
                }
            });

            setTimeout(() => {
                console.log('\nTest selesai. Keluar dalam 3 detik...');
                setTimeout(() => process.exit(0), 3000);
            }, 5000);
        }
        if (update.connection === 'close') {
            console.error('Connection closed:', JSON.stringify(update.lastDisconnect?.error?.output || 'unknown'));
            process.exit(1);
        }
    });
    
    sock.ev.on('creds.update', async () => {
        const { saveCreds } = await useMultiFileAuthState(path.join(__dirname, 'auth_info_baileys'));
        await saveCreds();
    });
}
testSend();
