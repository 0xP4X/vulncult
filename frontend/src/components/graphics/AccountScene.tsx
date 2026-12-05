import './AccountScene.css';

/**
 * Sign-in illustration: a saved report window, a re-test trend card and the
 * host network behind them, drawn in the brand palette on a navy panel.
 * Fictional example.com hosts only. Decorative: hidden from assistive tech.
 */
export function AccountScene() {
  return (
    <div className="acs" aria-hidden="true">
      <svg className="acs-net" viewBox="0 0 600 440" preserveAspectRatio="xMidYMid slice" focusable="false">
        <defs>
          <pattern id="acs-dots" width="22" height="22" patternUnits="userSpaceOnUse">
            <circle cx="1" cy="1" r="1" fill="rgba(183,206,217,0.10)" />
          </pattern>
          <radialGradient id="acs-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0" stopColor="#5b839a" stopOpacity="0.3" />
            <stop offset="1" stopColor="#5b839a" stopOpacity="0" />
          </radialGradient>
        </defs>
        <rect width="600" height="440" fill="url(#acs-dots)" />
        <circle cx="300" cy="220" r="220" fill="url(#acs-glow)" />
        <g className="acs-links">
          <path d="M40 70 L170 36 L300 88 L440 44 L570 100" />
          <path d="M30 240 L140 180 L300 88 M140 180 L240 290 L400 320 L530 260 L570 100" />
          <path d="M440 44 L530 260 M240 290 L180 410 L360 424 L400 320 M50 370 L180 410" />
        </g>
        <path className="acs-pulse p1" d="M40 70 L170 36 L300 88 L440 44 L570 100" />
        <path className="acs-pulse p2" d="M30 240 L140 180 L300 88" />
        <path className="acs-pulse p3" d="M240 290 L400 320 L530 260 L570 100" />
        <g className="acs-nodes">
          {[
            [40, 70], [170, 36], [300, 88], [440, 44], [570, 100], [30, 240], [140, 180],
            [240, 290], [400, 320], [530, 260], [180, 410], [360, 424], [50, 370],
          ].map(([cx, cy]) => (
            <circle key={`${cx}-${cy}`} cx={cx} cy={cy} r={3.5} />
          ))}
        </g>
        <circle className="acs-ping" cx="570" cy="100" r="4" />
      </svg>

      <div className="acs-win">
        <div className="acs-bar">
          <i />
          <i />
          <i />
          <span>vulncult.com/account/reports</span>
        </div>
        <div className="acs-body">
          <div className="acs-head">
            <div>
              <code>app.example.com</code>
              <small>Saved assessment · signed evidence</small>
            </div>
            <span className="acs-chip">Saved</span>
          </div>
          <div className="acs-grid">
            <div className="acs-score">
              <svg viewBox="0 0 80 80" focusable="false">
                <circle cx="40" cy="40" r="32" className="track" />
                <circle cx="40" cy="40" r="32" className="fill" pathLength={100} />
              </svg>
              <b>82</b>
              <small>Grade B</small>
            </div>
            <ul className="acs-findings">
              <li><i className="h" /><span>TLS 1.0 accepted</span><em className="h">High</em></li>
              <li><i className="m" /><span>Content-Security-Policy not set</span><em className="m">Medium</em></li>
              <li><i className="l" /><span>Server version disclosed</span><em className="l">Low</em></li>
              <li><i className="p" /><span>Session cookie flags</span><em className="p">Passed</em></li>
            </ul>
          </div>
          <div className="acs-evidence">
            <span>evidence</span>
            <code>GET / → strict-transport-security: max-age=31536000</code>
          </div>
        </div>
      </div>

      <div className="acs-card">
        <div className="acs-card-head">
          <span>Weekly re-test</span>
          <em>Mon 09:00</em>
        </div>
        <svg className="acs-spark" viewBox="0 0 180 56" preserveAspectRatio="none" focusable="false">
          <defs>
            <linearGradient id="acs-area" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="#6fae8a" stopOpacity="0.35" />
              <stop offset="1" stopColor="#6fae8a" stopOpacity="0" />
            </linearGradient>
          </defs>
          <path d="M0 46 L36 40 L72 42 L108 26 L144 20 L180 8 V56 H0 Z" fill="url(#acs-area)" />
          <path className="acs-spark-line" d="M0 46 L36 40 L72 42 L108 26 L144 20 L180 8" />
          <circle cx="180" cy="8" r="3" />
        </svg>
        <div className="acs-card-foot">
          <span>64 → 82</span>
          <b>+18 since first run</b>
        </div>
      </div>

      <div className="acs-toast">
        <i />
        Report saved to your account
      </div>
    </div>
  );
}
