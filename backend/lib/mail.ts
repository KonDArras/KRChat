// Fixed mail templates (I9): the 6-digit code and fixed text, nothing else. Each mail has a plain-text
// body and an HTML body with inline styles only: no images, no remote fonts or CSS, no links, no tracking.
type Copy = { subject: string; heading: string; lines: string[]; footer: string };
export type MailBody = { subject: string; text: string; html: string };

const COPY: { signup: Copy; recover: Copy } = {
  signup: {
    subject: "Your KaraChat code",
    heading: "Your sign-up code",
    lines: ["Type this code in KaraChat to confirm your email. It expires in 15 minutes."],
    footer: "You get this email because someone used this address to sign up for KaraChat.",
  },
  recover: {
    subject: "KaraChat account recovery",
    heading: "Your recovery code",
    lines: [
      "Type this code in KaraChat to recover your account. It expires in 15 minutes.",
      "Recovering signs out all your other devices. If you did not ask for this, ignore this email; your recovery words are still needed.",
    ],
    footer: "You get this email because someone asked to recover the KaraChat account for this address.",
  },
};

// Same colours as the app: wall #141218, spray green #39ff14, spray pink #ff2bd6.
// Every value goes through esc(): today they are constants and digits, but a later template may take a handle.
export const esc = (s: string) => s.replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);
const FONT = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";
function html(raw: Copy, rawCode: string): string {
  const c = { subject: esc(raw.subject), heading: esc(raw.heading), lines: raw.lines.map(esc), footer: esc(raw.footer) };
  const code = esc(rawCode);
  const p = (s: string) => `<p style="margin:0 0 14px;font:16px/1.5 ${FONT};color:#2a2730">${s}</p>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>${c.subject}</title></head>
<body style="margin:0;padding:0;background:#e4e1dc">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#e4e1dc"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border:3px solid #141218;border-radius:14px;overflow:hidden">
<tr><td style="background:#141218;padding:22px 28px 18px;border-bottom:6px solid #ff2bd6">
<span style="font:900 30px/1 'Arial Black',Impact,${FONT};letter-spacing:-1px;color:#39ff14">Kara</span><span style="font:900 30px/1 'Arial Black',Impact,${FONT};letter-spacing:-1px;color:#ffffff">Chat</span>
</td></tr>
<tr><td style="padding:28px 28px 8px">
<h1 style="margin:0 0 16px;font:800 22px/1.25 ${FONT};color:#141218">${c.heading}</h1>
${p(c.lines[0])}
<div style="margin:22px 0 24px;padding:18px 0 18px 10px;border:3px dashed #ff2bd6;border-radius:12px;background:#fbf7fb;text-align:center;font:700 36px/1 'SFMono-Regular',Consolas,'Courier New',monospace;letter-spacing:10px;color:#141218">${code}</div>
${c.lines.slice(1).map(p).join("")}
</td></tr>
<tr><td style="padding:14px 28px 22px;border-top:1px solid #e4e1dc;font:13px/1.5 ${FONT};color:#6b6672">${c.footer}</td></tr>
</table></td></tr></table></body></html>`;
}

const build = (c: Copy) => (code: string): MailBody => ({
  subject: c.subject,
  text: `${c.heading}: ${code}\n\n${c.lines.join("\n\n")}\n\n${c.footer}`,
  html: html(c, code),
});

export const MAIL = { signup: build(COPY.signup), recover: build(COPY.recover) };
