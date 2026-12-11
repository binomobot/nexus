function HomeScreen({ devices }: { devices: any[] }) {
  const [myDevices, setMyDevices] = useState<any[]>([]);

  useEffect(() => {
    invoke('get_trusted_devices').then((d: any[]) => setMyDevices(d));
  }, []);

  return (
    <div className="screen home">
      <h1>AirShare Home</h1>
      <div className="device-grid">
        <div className="device-card trusted">
          <div className="device-icon">💻</div>
          <div className="device-name">This Device</div>
          <div className="device-status">Online</div>
        </div>
        {devices.map((d: any) => (
          <div key={d.id} className="device-card">
            <div className="device-icon">🖥️</div>
            <div className="device-name">{d.name}</div>
            <div className="device-status">{d.trusted ? 'Trusted' : 'Unknown'}</div>
            <button className="btn-pair" onClick={() => alert('Pair: ' + d.name)}>
              {d.trusted ? 'Paired' : 'Pair'}
            </button>
          </div>
        ))}
      </div>

      <div className="section">
        <h2>Trusted Devices</h2>
        <div className="device-list">
          {myDevices.map((d: any) => (
            <div key={d.id} className="device-row">
              <span className="device-name">{d.name}</span>
              <span className="device-id">{d.id}</span>
              <button className="btn-revoke" onClick={() => alert('Revoke: ' + d.name)}>
                Revoke
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default HomeScreen;
