import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import { AppProviders } from './app/providers';
import './index.css';
import './styles/workspace.css';
import './styles/auth.css';
import './styles/aegis-theme.css';
ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode>
    <AppProviders><App /></AppProviders>
  </React.StrictMode>);
