
function HeroSection() {
    return (
        <main className="container">
            <section className="hero-grid">

                <div className="about-col">
                    <h1>
                        Find vulnerabilities
                        <br />
                        before attackers do.
                    </h1>

                    <p className="lede">
                        DevGuard AI is a hybrid code security auditor
                        that combines fast rule-based static scanning
                        with Gemini AI contextual security analysis.
                        Scan source files or entire ZIP projects,
                        understand security risks, receive AI-powered
                        secure fixes, and download a professional
                        security report.
                    </p>


<ul className="coverage-list">
    <li>🛡️ Rule-Based Static Scanner</li>
    <li>🤖 AI Contextual Vulnerability Detection</li>
    <li>💡 Secure Fix Suggestions</li>
    <li>📊 Security Score Dashboard</li>
    <li>📄 Downloadable PDF Security Report</li>
</ul>


                </div>

                <div className="upload-col">

<form id="upload-form">
    <label className="dropzone">
        <span className="upload-icon">⇧</span>

        <span className="dz-title">
            Drop a source file or ZIP project
        </span>

        <span className="dz-sub">
            Supports .zip, .java, .py, .js and .cpp files
        </span>
    </label>
    <button id="scan-btn" type="button">
    🛡️ Run security scan
</button>
<p>
    Static analysis only • Files are never executed.
</p>
</form>

                </div>

            </section>
        </main>
    )
}

export default HeroSection
