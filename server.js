const express = require('express');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

// Serve static files from the current directory
app.use(express.static(__dirname));

// Keep track of rooms and their users
const rooms = new Map();

io.on('connection', (socket) => {
  console.log(`[+] User connected: ${socket.id}`);

  // 1. Join a room
  socket.on('join-room', (roomId) => {
    // Leave previous rooms
    Array.from(socket.rooms).forEach(r => {
      if (r !== socket.id) socket.leave(r);
    });

    socket.join(roomId);
    
    if (!rooms.has(roomId)) {
      rooms.set(roomId, new Set());
    }
    rooms.get(roomId).add(socket.id);

    console.log(`[R] User ${socket.id} joined room ${roomId}`);

    // Notify room that a new user joined
    socket.to(roomId).emit('user-joined', socket.id);
  });

  // 2. Key Exchange (Sender -> Room)
  socket.on('send-public-key', ({ roomId, publicKeyPEM }) => {
    console.log(`[K] Key exchange triggered in ${roomId}`);
    // Broadcast public key to others in the room
    socket.to(roomId).emit('receive-public-key', { senderId: socket.id, publicKeyPEM });
  });

  // 3. Relay Encrypted Messages
  socket.on('send-encrypted-message', ({ roomId, payload }) => {
    console.log(`[M] Relaying message in ${roomId} (${payload.length} chars)`);
    // Pass the payload only to others in the room (the server does not have the keys to decrypt this)
    socket.to(roomId).emit('receive-encrypted-message', { senderId: socket.id, payload });
  });

  // 4. Handle Disconnect
  socket.on('disconnecting', () => {
    Array.from(socket.rooms).forEach(roomId => {
      if (roomId !== socket.id) {
        socket.to(roomId).emit('user-left', socket.id);
        if (rooms.has(roomId)) {
          rooms.get(roomId).delete(socket.id);
          if (rooms.get(roomId).size === 0) rooms.delete(roomId);
        }
      }
    });
  });

  socket.on('disconnect', () => {
    console.log(`[-] User disconnected: ${socket.id}`);
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`=========================================`);
  console.log(`SecureLink Signaling Server running on:`);
  console.log(`http://localhost:${PORT}`);
  console.log(`=========================================`);
});
