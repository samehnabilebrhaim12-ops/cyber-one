# Cyber One

An interactive cryptography lab and hacker-mission game built for a university Security course project (**Team Cyber One**, under the supervision of **Dr. David Kamal**).

- **Zero servers, zero build step** — pure HTML, CSS, and vanilla JavaScript.
- **9 ciphers** across Classical, Symmetric, and Asymmetric families (`Caesar`, `Vigenère`, `Playfair`, `Hill`, `Rail Fence`, `Jefferson Disk`, `One-Time Pad`, `AES-256-GCM`, `RSA-OAEP 2048`).
- **Operation Cyber One** — a 9-level mission game with live timer, sound effects, hints, and scoring.

---

## Run Locally

1. Download or clone this folder.
2. Double-click `index.html` to open it in any modern browser.

> **Note on AES & RSA:** The browser's Web Crypto API (`crypto.subtle`) only runs in a **secure context** (`https://` or `http://localhost`). If you open `index.html` directly via `file://`, classical ciphers will work, and a warning banner will appear for AES/RSA. To test AES and RSA locally, serve the folder over `localhost`:
> ```bash
> python -m http.server 8080
> ```
> Then open `http://localhost:8080`.

---

## Deploy to Static Hosting (with Custom Domain & HTTPS)

Because Cyber One uses hash-based routing (`#home`, `#ciphers`, `#mission`, `#caesar`, etc.), no server rewrite rules are needed.

### Option 1: Netlify
1. Log in to [Netlify](https://app.netlify.com/) and click **Add new site → Deploy manually**.
2. Drag and drop the project folder (`index.html`, `style.css`, `app.js`, `README.md`) into the upload area.
3. **Custom Domain & HTTPS:** Go to **Domain management → Add a domain**, enter your custom domain, and point your DNS `A` / `CNAME` record to Netlify as prompted. Netlify provisions a free Let's Encrypt **HTTPS** certificate automatically.

### Option 2: Vercel
1. Install the Vercel CLI (`npm i -g vercel`) or push the folder to GitHub and import it at [vercel.com/new](https://vercel.com/new).
2. Leave **Framework Preset** as `Other` and **Build Command** empty; set **Output Directory** to `.`.
3. **Custom Domain & HTTPS:** Open **Project Settings → Domains**, add your custom domain, and update your DNS records as shown. Vercel enables **HTTPS** automatically.

### Option 3: GitHub Pages
1. Push the repository to GitHub.
2. Open **Settings → Pages**, select **Deploy from a branch**, choose `main` and `/ (root)`, and click **Save**.
3. **Custom Domain & HTTPS:** Enter your domain in **Custom domain**, add the `CNAME` or `A` records at your DNS provider, and check **Enforce HTTPS**.
