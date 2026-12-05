import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

async function request(path, options = {}) {
  const { method, data, signal } = options;
  const response = await fetch(`/api/v1${path}`, {
    signal,
    ...(method || data ? {
      method: method || 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: data === undefined ? undefined : JSON.stringify(data),
    } : {}),
  });
  if (response.status === 204) return null;
  const body = await response.json();
  if (!response.ok) throw Object.assign(new Error(body.error), { status: response.status });
  return body;
}

function Form({ onSubmit, button, children, reset = false }) {
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');
  async function submit(event) {
    event.preventDefault();
    const form = event.currentTarget;
    setPending(true);
    setMessage('');
    try {
      const result = await onSubmit(Object.fromEntries(new FormData(form)));
      if (reset) form.reset();
      setMessage(result || '');
    } catch (error) {
      setMessage(error.message);
    } finally {
      setPending(false);
    }
  }
  return (
    <form onSubmit={submit}>
      {children}
      <button disabled={pending}>{pending ? 'Please wait…' : button}</button>
      <div role="status">{message}</div>
    </form>
  );
}

function Auth({ onLogin }) {
  const [register, setRegister] = useState(false);
  return (
    <main className="auth">
      <h2>{register ? 'Create an account' : 'Sign in'}</h2>
      <Form key={String(register)} button={register ? 'Register' : 'Sign in'}
        onSubmit={async data => {
          if (!register) return void onLogin(await request('/auth/login', { data }));
          await request('/auth/register', { data });
          onLogin(await request('/auth/login', { data: { email: data.email, password: data.password } }));
        }}>
        {register && <label>Name<input name="displayName" autoComplete="name" required maxLength={80}/></label>}
        <label>Email<input name="email" type="email" autoComplete="username" required maxLength={254}/></label>
        <label>Password<input name="password" type="password" required maxLength={128}
          minLength={register ? 12 : undefined} autoComplete={register ? 'new-password' : 'current-password'}/></label>
        {register && <label>Role<select name="role"><option value="lender">Lender</option>
          <option value="organiser">Organiser</option></select></label>}
      </Form>
      <button className="secondary" onClick={() => setRegister(value => !value)}>
        {register ? 'Back to sign in' : 'Create an account'}
      </button>
    </main>
  );
}

function Catalog({ artifacts, onSearch }) {
  return (
    <section>
      <h2>Artifact catalog</h2>
      <Form button="Search" onSubmit={data => onSearch(data.q)}>
        <label>Search artifacts<input name="q" type="search" maxLength={100}/></label>
      </Form>
      {artifacts.length === 0 && <p>No matching artifacts.</p>}
      <ul className="catalog">{artifacts.map(artifact => (
        <li key={artifact.id}>
          <h3>#{artifact.id} · {artifact.title}</h3>
          <p>{artifact.description}</p>
          {/* VULN V05 (stored XSS): the lender-authored story is rendered as
              raw HTML. A story saved as e.g. <img src=x onerror=...> executes
              in every viewer's browser, including staff. */}
          {artifact.story && <div className="story" dangerouslySetInnerHTML={{ __html: artifact.story }}/>}
        </li>
      ))}</ul>
    </section>
  );
}

function LoanActions({ account }) {
  const [loanId, setLoanId] = useState('');
  const [loan, setLoan] = useState(null);
  const [note, setNote] = useState('');

  async function run(label, fn) {
    setNote('');
    try {
      const result = await fn();
      setLoan(result && result.id ? result : loan);
      setNote(`${label}: ok`);
    } catch (error) {
      setNote(`${label}: ${error.message}`);
    }
  }

  return (
    <section>
      <h2>Loan workspace ({account.role})</h2>
      <Form button="Load loan" onSubmit={async data => {
        const id = Number(data.loanId);
        setLoanId(data.loanId);
        const result = await request(`/loans/${id}`);
        setLoan(result);
        return `Loaded loan #${id}`;
      }}>
        <label>Loan id<input name="loanId" inputMode="numeric" required/></label>
      </Form>
      {loan && <div className="loan-detail">
        <p><strong>#{loan.id}</strong> · {loan.exhibition} · <span>{loan.status}</span></p>
        <p>{loan.startsOn} – {loan.endsOn}</p>
        <div className="actions">
          {account.role === 'lender' &&
            <button onClick={() => run('consent', () => request(`/loans/${loan.id}/consent`, { data: { approve: true } }))}>Lender consent</button>}
          {account.role === 'conservator' &&
            <button onClick={() => run('condition', () => request(`/loans/${loan.id}/condition`,
              { data: { phase: 'pre', outcome: 'cleared', notes: 'Pre-loan check: no visible damage.' } }))}>Record pre-loan clearance</button>}
          {account.role === 'officer' && <>
            <button onClick={() => run('approve', () => request(`/loans/${loan.id}/approve`, { data: {} }))}>Approve</button>
            <button onClick={() => run('token', async () => {
              const t = await request(`/loans/${loan.id}/handover-token`, { method: 'GET' });
              setNote(`pickup code: ${t.pickupCode}`); return loan;
            })}>Get handover token</button>
            <button onClick={() => run('close', () => request(`/loans/${loan.id}/close`, { data: {} }))}>Close</button>
          </>}
        </div>
        <pre>{JSON.stringify(loan, null, 2)}</pre>
      </div>}
      <div role="status">{note}</div>
    </section>
  );
}

function AuditLog() {
  const [events, setEvents] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    request('/admin/audit', { method: 'GET' }).then(setEvents).catch(e => setError(e.message));
  }, []);
  if (error) return <section><h2>Audit log</h2><p role="alert">{error}</p></section>;
  if (!events) return <section><h2>Audit log</h2><p role="status">Loading…</p></section>;
  return (
    <section>
      <h2>Audit log</h2>
      <ul className="catalog">{events.slice(0, 30).map(e => (
        <li key={e.id}><p>#{e.id} · actor {e.actorId ?? '—'} · <strong>{e.action}</strong>
          {e.loanId ? ` · loan ${e.loanId}` : ''} {e.detail ? `· ${e.detail}` : ''}</p></li>
      ))}</ul>
    </section>
  );
}

function Dashboard({ account }) {
  const [artifacts, setArtifacts] = useState([]);
  const [loans, setLoans] = useState([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const [catalog, drafts] = await Promise.all([
          request('/artifacts', { signal: controller.signal }),
          account.role === 'organiser'
            ? request('/loans', { signal: controller.signal }) : [],
        ]);
        setArtifacts(catalog);
        setLoans(drafts);
      } catch (failure) {
        if (!controller.signal.aborted) setError(failure.message);
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    load();
    return () => controller.abort();
  }, [account.role]);

  if (loading) return <main><p role="status">Loading catalog…</p></main>;
  if (error) return <main><p role="alert">{error}</p></main>;
  return (
    <main className="dashboard">
      <Catalog artifacts={artifacts} onSearch={async q => {
        setArtifacts(await request(`/artifacts?q=${encodeURIComponent(q)}`, { method: 'GET' }));
      }}/>

      {account.role === 'lender' && <section>
        <h2>Register an artifact</h2>
        <Form button="Add artifact" reset onSubmit={async data => {
          const artifact = await request('/artifacts', { data });
          setArtifacts(current => [artifact, ...current.filter(item => item.id !== artifact.id)]);
          return 'Artifact added.';
        }}>
          <label>Title<input name="title" required maxLength={100}/></label>
          <label>Description<textarea name="description" required maxLength={1000}/></label>
          <label>Provenance story (shown on catalog)<textarea name="story" maxLength={4000}/></label>
        </Form>
      </section>}

      {account.role === 'organiser' && <div className="loan-workspace">
        <section>
          <h2>Draft a loan request</h2>
          <Form button="Save draft" reset onSubmit={async data => {
            const loan = await request('/loans', { data: { ...data, artifactId: Number(data.artifactId) } });
            setLoans(current => [loan, ...current]);
            return 'Draft saved.';
          }}>
            <label>Artifact<select name="artifactId" required defaultValue="">
              <option value="" disabled>Choose an artifact</option>
              {artifacts.map(artifact => <option key={artifact.id} value={artifact.id}>{artifact.title}</option>)}
            </select></label>
            <label>Exhibition<input name="exhibition" required maxLength={120}/></label>
            <div className="dates">
              <label>From<input name="startsOn" type="date" required/></label>
              <label>To<input name="endsOn" type="date" required/></label>
            </div>
          </Form>
        </section>
        <section>
          <h2>My loan requests</h2>
          {loans.length === 0 && <p>No drafts yet.</p>}
          <ul className="catalog">{loans.map(loan => (
            <li key={loan.id}>
              <h3>#{loan.id} · {loan.exhibition}</h3>
              <p>{loan.startsOn} – {loan.endsOn} · <strong>{loan.status}</strong></p>
              <div className="actions">
                <button onClick={async () => {
                  const updated = await request(`/loans/${loan.id}/submit`, { data: {} }).catch(e => ({ error: e.message }));
                  setLoans(cur => cur.map(l => l.id === loan.id ? (updated.id ? updated : l) : l));
                }}>Submit</button>
                <button onClick={async () => {
                  const updated = await request(`/loans/${loan.id}/return`, { data: {} }).catch(e => ({ error: e.message }));
                  setLoans(cur => cur.map(l => l.id === loan.id ? (updated.id ? updated : l) : l));
                }}>Start return</button>
              </div>
            </li>
          ))}</ul>
        </section>
      </div>}

      {(account.role === 'conservator' || account.role === 'officer') && <LoanActions account={account}/>}
      {account.role === 'officer' && <AuditLog/>}
    </main>
  );
}

function App() {
  const [account, setAccount] = useState(undefined);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    request('/me', { method: 'GET', signal: controller.signal }).then(setAccount).catch(failure => {
      if (controller.signal.aborted) return;
      if (failure.status !== 401) setError(failure.message);
      setAccount(null);
    });
    return () => controller.abort();
  }, []);
  return (
    <>
      <header>
        <h1>MiraasLoop</h1>
        {account && <div className="identity">
          <span>{account.displayName} · {account.role}</span>
          <button className="secondary" onClick={async () => {
            try {
              await request('/auth/logout', { data: {} });
              setError('');
              setAccount(null);
            } catch (failure) {
              setError(failure.message);
            }
          }}>Sign out</button>
        </div>}
      </header>
      {error && <p className="notice" role="alert">{error}</p>}
      {account === undefined && <main><p role="status">Checking session…</p></main>}
      {account === null && <Auth onLogin={user => { setError(''); setAccount(user); }}/>}
      {account && <Dashboard key={account.id} account={account}/>}
    </>
  );
}

createRoot(document.getElementById('root')).render(<App/>);
