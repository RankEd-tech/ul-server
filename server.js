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
  socket.on("msg", d => {
    if (code && d && typeof d === "object") socket.to(code).emit("msg", { ...d, from: rooms.get(code).get(socket.id) });
  });
  socket.on("disconnect", () => {
    const room = rooms.get(code); if (!room) return;
    const slot = room.get(socket.id); room.delete(socket.id); socket.to(code).emit("gone", slot);
    if (slot === 0) rooms.delete(code);
    if (!room.size) rooms.delete(code);
  });
});
server.listen(process.env.PORT || 3000, () => console.log("Open http://localhost:3000"));
