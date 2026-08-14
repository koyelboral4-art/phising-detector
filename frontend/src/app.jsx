import React, { useState } from 'react';

export default function App() {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    const res = await fetch('http://127.0.0.1:8000/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, text_content: '' }),
    });
    const data = await res.json();
    setResult(data);
  };

  return (
    <div style={{ padding: '30px', fontFamily: 'sans-serif', maxWidth: '450px', margin: '40px auto', border: '1px solid #ccc', borderRadius: '8px' }}>
      <h2>🛡️ Phishing Detector</h2>
      <form onSubmit={handleScan}>
        <input
          type="text"
          placeholder="Paste website URL here..."
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          style={{ width: '100%', padding: '10px', marginBottom: '10px', boxSizing: 'border-box' }}
        />
        <button type="submit" style={{ width: '100%', padding: '10px', backgroundColor: '#007bff', color: '#fff', border: 'none', borderRadius: '4px', cursor: 'pointer' }}>
          Check Website
        </button>
      </form>

      {result && (
        <div style={{ marginTop: '20px', padding: '15px', border: '1px solid #ddd', borderRadius: '6px' }}>
          <h3>Status: {result.status}</h3>
          <p>Risk Score: {result.risk_score} / 100</p>
          <ul>
            {result.reasons.map((r, i) => <li key={i}>{r}</li>)}
          </ul>
        </div>
      )}
    </div>
  );
}