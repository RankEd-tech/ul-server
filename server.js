const express = require("express"), http = require("http"), { Server } = require("socket.io");
const app = express(), server = http.createServer(app), io = new Server(server);
app.use(express.static(__dirname + "/public"));
const rooms = new Map(); // code -> Map(socket id -> slot)
io.on("connection", socket => {
  let code = null;
  socket.on("join", (want, reply) => {
    if (code || typeof reply !== "function") return;
    let c = typeof want === "string" ? want.trim().toUpperCase() : "";
    if (!c) { do c = Math.random().toString(36).slice(2, 6).toUpperCase(); while (c.length < 4 || rooms.has(c)); rooms.set(c, new Map()); }
    const room = rooms.get(c);
    if (!room) return reply({ error: "No room with that code." });
    if (room.size >= 10) return reply({ error: "That room is full." });
    let slot = 0; while ([...room.values()].includes(slot)) slot++;
    room.set(socket.id, slot); code = c; socket.join(c); reply({ code, slot });
  });
  socket.on("me", p => {
    if (!code || !p || ![p.x, p.y, p.an].every(Number.isFinite)) return;
    socket.to(code).emit("peer", { id: socket.id, slot: rooms.get(code).get(socket.id), x: p.x, y: p.y, an: p.an });
  });
  socket.on("disconnect", () => {
    const room = rooms.get(code); if (!room) return;
    room.delete(socket.id); socket.to(code).emit("gone", socket.id);
    if (!room.size) rooms.delete(code);
  });
});
server.listen(process.env.PORT || 3000, () => console.log("Open http://localhost:3000"));
