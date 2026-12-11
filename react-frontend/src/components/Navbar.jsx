
function Navbar() {
    return (
        <header className="topbar">
            <div className="brand">
                <svg
                    width="22"
                    height="22"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.7"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                >
                    <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z" />
                    <path d="m9 12 2 2 4-4" />
                </svg>

                <span className="brand-name">DevGuard AI</span>
            </div>

            <span className="brand-tag">
                Hybrid Static Security Auditor · Gemini AI Powered
            </span>
        </header>
    )
}

export default Navbar