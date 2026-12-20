require("dotenv").config();
const express = require("express");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

// Middlewares
app.use(express.json());
app.use(cookieParser());

// Ruta de login
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  // validación
  if (!email || !password) {
    return res.status(400).json({ message: "Faltan credenciales" });
  }

  const payload = { sub: "user_123", email, role: "user" };

  // Generar JWT
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "1h" });

  // Enviar JWT en una cookie httpOnly
  res.cookie("access_token", token, {
    httpOnly: true, // No accesible desde document.cookie (mitiga XSS)
    secure: process.env.NODE_ENV === "production", // Solo HTTPS en producción
    sameSite: "lax", // 'strict' o 'none' (con secure: true) según tu frontend
    maxAge: 60 * 60 * 1000, // 1 hora en milisegundos
    path: "/",
  });

  return res.status(200).json({ message: "Autenticación exitosa" });
});

// Middleware para verificar el JWT desde la cookie
function verifyAuth(req, res, next) {
  const token = req.cookies.access_token;

  if (!token) {
    return res.status(401).json({ message: "No autenticado" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (err) {
    return res.status(401).json({ message: "Token inválido o expirado" });
  }
}

// Ruta protegida de prueba
app.get("/perfil", verifyAuth, (req, res) => {
  return res.json({ user: req.user });
});

// Cerrar sesión (limpiar cookie)
app.post("/logout", (req, res) => {
  res.clearCookie("access_token", {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
  });
  return res.json({ message: "Sesión cerrada" });
});

app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});


/*
ejemplo desde la terminal de Git

Se debe de ejecutar:
node .server.js 

y luego:
curl -i -c cookies.txt -X POST http://localhost:3000/login \
  -H "Content-Type: application/json" \
  -d '{"email":"ana@ejemplo.com","password":"123"}'
*/