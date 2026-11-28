import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

async function request(path, data, signal) {
  const response = await fetch(`/api/v1${path}`, {
    signal,
    ...(data && {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    }),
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
          if (!register) return void onLogin(await request('/auth/login', data));
          await request('/auth/register', data);
          onLogin(await request('/auth/login', { email: data.email, password: data.password }));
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
        <li key={artifact.id}><h3>{artifact.title}</h3><p>{artifact.description}</p></li>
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
          request('/artifacts', null, controller.signal),
          account.role === 'organiser' ? request('/loans', null, controller.signal) : [],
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
        setArtifacts(await request(`/artifacts?q=${encodeURIComponent(q)}`));
      }}/>
      {account.role === 'lender' && <section>
        <h2>Register an artifact</h2>
        <Form button="Add artifact" reset onSubmit={async data => {
          const artifact = await request('/artifacts', data);
          setArtifacts(current => [artifact, ...current.filter(item => item.id !== artifact.id)]);
          return 'Artifact added.';
        }}>
          <label>Title<input name="title" required maxLength={100}/></label>
          <label>Description<textarea name="description" required maxLength={1000}/></label>
        </Form>
      </section>}
      {account.role === 'organiser' && <div className="loan-workspace">
        <section>
          <h2>Draft a loan request</h2>
          <Form button="Save draft" reset onSubmit={async data => {
            const loan = await request('/loans', { ...data, artifactId: Number(data.artifactId) });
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
          <h2>My loan drafts</h2>
          {loans.length === 0 && <p>No drafts yet.</p>}
          <ul className="catalog">{loans.map(loan => (
            <li key={loan.id}>
              <h3>{loan.exhibition}</h3>
              <p>{loan.startsOn} – {loan.endsOn} · {loan.status}</p>
            </li>
          ))}</ul>
        </section>
      </div>}
    </main>
  );
}

function App() {
  const [account, setAccount] = useState(undefined);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    request('/me', null, controller.signal).then(setAccount).catch(failure => {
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
              await request('/auth/logout', {});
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
