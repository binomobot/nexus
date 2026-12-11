function DeviceScreen({ devices }: { devices: any[] }) {
  return (
    <div className="screen device">
      <h1>Device Manager</h1>
      <div className="device-list">
        <div className="device-header">
          <span>Name</span>
          <span>Address</span>
          <span>Status</span>
          <span>Action</span>
        </div>
        {devices.length === 0 ? (
          <div className="empty">No devices discovered</div>
        ) : (
          devices.map((d: any) => (
            <div key={d.id} className="device-row">
              <span className="device-name">{d.name}</span>
              <span className="device-address">{d.address}</span>
              <span className="device-status">{d.trusted ? 'Trusted' : 'Unknown'}</span>
              <button
                className={`btn-pair ${d.trusted ? 'paired' : ''}`}
                onClick={() => alert(d.trusted ? 'Already paired' : 'Pair: ' + d.name)}
              >
                {d.trusted ? 'Paired' : 'Pair'}
              </button>
            </div>
          ))}
        )}
      </div>
    </div>
  );
}

export default DeviceScreen;
