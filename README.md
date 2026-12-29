# 🔐 Secure Password Generator

A modern, futuristic, fully responsive **Secure Password Generator** built with pure **HTML5**, **CSS3**, and **JavaScript**. It uses the browser's built-in **Web Crypto API** to generate cryptographically secure random passwords entirely on the client side — with zero backend services and zero data tracking.

**Live Website:** https://vismitha1411.github.io/Password-_-generator/

---

## ✨ Features

- **Cryptographically Secure Generation**: Uses `window.crypto.getRandomValues()` with rejection sampling (eliminating modulo bias) and Fisher–Yates shuffling.
- **Customizable Length (6–32 characters)**: Glowing custom range slider plus quick preset buttons (`8`, `12`, `16`, `24`, `32`).
- **Character Type Toggles**:
  - Uppercase Letters (`A–Z`)
  - Lowercase Letters (`a–z`)
  - Numbers (`0–9`)
  - Special Characters (`@ # $ % & ! * ? ^ ~ - + =`)
- **Guaranteed Category Inclusion**: Ensures at least one character from every selected category appears in each generated password.
- **Animated Strength Meter**: Evaluates cryptographic entropy and character diversity to show **Weak** (Red), **Medium** (Yellow), or **Strong** (Green), alongside bit entropy and estimated crack time.
- **Syntax-Highlighted Display**: Color-codes uppercase, lowercase, numbers, and special symbols for instant readability while copying pure plaintext.
- **One-Click Copy & Fallback**: Uses the Clipboard API with a reliable fallback for local `file://` usage, accompanied by toast feedback.
- **Show / Hide Toggle**: Mask or reveal generated passwords at any time.
- **Session-Only History**: Keeps up to 15 recent passwords in memory for the current session only (never saved to `localStorage` or cookies), complete with per-item reveal/copy controls and a **Clear History** button.
- **Accessible Validation**: Displays an animated alert if no character options are selected.
- **Futuristic Cybersecurity UI**: Dark navy and purple gradient theme, glassmorphism cards, neon blue & violet glows, interactive animated background particles, and `prefers-reduced-motion` support.
- **Educational Sections**: Includes *Why Use a Strong Password?* and *Password Security Tips*.

---

## 📁 Project Structure

```text
secure-password-generator/
├── index.html   # Semantic HTML5 layout & inline SVG icons
├── style.css    # Glassmorphism theme, neon effects & responsive styles
├── script.js    # Web Crypto API generator, strength meter, history & particles
└── README.md    # Documentation & GitHub Pages deployment guide
```

---

## 🚀 Run Locally

No build tools, dependencies, or server are required:

1. Download or clone the repository.
2. Open `index.html` directly in any modern browser (Chrome, Edge, Firefox, Safari).

---

## 🌐 Deploy to GitHub Pages

1. Push the project files (`index.html`, `style.css`, `script.js`, `README.md`) to a GitHub repository.
2. Go to **Settings → Pages**.
3. Under **Build and deployment**, select **Deploy from a branch**.
4. Choose your `main` branch and `/ (root)` folder, then click **Save**.
5. Your live website will be published at `https://<your-username>.github.io/<repository-name>/`.

---

## 🔒 Security & Privacy

- All randomness is generated locally using the **Web Crypto API** (`crypto.getRandomValues`).
- No passwords are transmitted, logged, or persisted to disk or browser storage.
- Password history exists strictly in memory and resets when you refresh or close the tab.
- Built with safe DOM APIs (`textContent` and element creation) to prevent XSS with special characters.

---

## 📱 Responsive & Accessible

- Fully responsive across desktop, tablet, and mobile viewports.
- Includes skip-to-content navigation, ARIA labels/live regions, keyboard focus indicators, and reduced-motion support.

---

Designed with ❤️ | Secure Password Generator
