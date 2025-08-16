// User Authentication System with Secure Login and Registration
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({
	secret: 'your_secret_key',
	resave: false,
	saveUninitialized: false,
	cookie: { secure: false } // Set to true if using HTTPS
}));

// In-memory user store (replace with DB in production)
const users = [];

// Middleware to check authentication
function isAuthenticated(req, res, next) {
	if (req.session.userId) {
		return next();
	}
	res.status(401).json({ message: 'Unauthorized' });
}

// Middleware for role-based access
function authorizeRoles(...roles) {
	return (req, res, next) => {
		const user = users.find(u => u.id === req.session.userId);
		if (user && roles.includes(user.role)) {
			return next();
		}
		res.status(403).json({ message: 'Forbidden: Insufficient role' });
	};
}

// Registration Route
app.post('/register', async (req, res) => {
	const { username, password, role } = req.body;
	if (!username || !password) {
		return res.status(400).json({ message: 'Username and password required' });
	}
	const existingUser = users.find(u => u.username === username);
	if (existingUser) {
		return res.status(409).json({ message: 'User already exists' });
	}
	const hashedPassword = await bcrypt.hash(password, 10);
	const user = {
		id: users.length + 1,
		username,
		password: hashedPassword,
		role: role || 'user' // Default role is 'user'
	};
	users.push(user);
	res.status(201).json({ message: 'User registered successfully' });
});

// Login Route
app.post('/login', async (req, res) => {
	const { username, password } = req.body;
	const user = users.find(u => u.username === username);
	if (!user) {
		return res.status(401).json({ message: 'Invalid credentials' });
	}
	const match = await bcrypt.compare(password, user.password);
	if (!match) {
		return res.status(401).json({ message: 'Invalid credentials' });
	}
	req.session.userId = user.id;
	res.json({ message: 'Login successful' });
});

// Logout Route
app.post('/logout', (req, res) => {
	req.session.destroy();
	res.json({ message: 'Logged out successfully' });
});

// Protected Route Example
app.get('/dashboard', isAuthenticated, (req, res) => {
	const user = users.find(u => u.id === req.session.userId);
	res.json({ message: `Welcome ${user.username}!`, role: user.role });
});

// Admin-only Route Example
app.get('/admin', isAuthenticated, authorizeRoles('admin'), (req, res) => {
	res.json({ message: 'Welcome to the admin panel!' });
});


// Root route for browser visits
app.get('/', (req, res) => {
	res.send('<h2>User Authentication API</h2><p>Use /register to sign up, /login to log in, /dashboard for protected route, /admin for admin-only route.</p>');
});

app.listen(PORT, () => {
	console.log(`Server running on http://localhost:${PORT}`);
});
