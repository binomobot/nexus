import React, { useState, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import HomeScreen from './components/HomeScreen';
import GestureScreen from './components/GestureScreen';
import TransferScreen from './components/TransferScreen';
import DeviceScreen from './components/DeviceScreen';
import SettingsScreen from './components/SettingsScreen';

const screens = ['home', 'gesture', 'transfer', 'device', 'settings'] as const;

type Screen = typeof screens[number];

function App() {
  const [screen, setScreen] = useState<Screen>('home');
  const [deviceId, setDeviceId] = useState('');
  const [devices, setDevices] = useState<any[]>([]);

  useEffect(() => {
    invoke('get_device_id').then((id: string) => setDeviceId(id));
    invoke('start_discovery');
    const interval = setInterval(() => {
      invoke('get_discovered_devices').then((d: any[]) => setDevices(d));
    }, 2000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="nexus-app">
      <header className="header">
        <div className="logo">NEXUS AirShare</div>
        <div className="device-id">{deviceId}</div>
        <nav className="nav">
          {screens.map((s) => (
            <button
              key={s}
              className={screen === s ? 'active' : ''}
              onClick={() => setScreen(s)}
            >
              {s.charAt(0).toUpperCase() + s.slice(1)}
            </button>
          ))}
        </nav>
      </header>

      <main className="main">
        {screen === 'home' && <HomeScreen devices={devices} />}
        {screen === 'gesture' && <GestureScreen />}
        {screen === 'transfer' && <TransferScreen />}
        {screen === 'device' && <DeviceScreen devices={devices} />}
        {screen === 'settings' && <SettingsScreen />}
      </main>
    </div>
  );
}

export default App;
