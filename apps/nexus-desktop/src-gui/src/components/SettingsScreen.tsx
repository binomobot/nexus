function SettingsScreen() {
  return (
    <div className="screen settings">
      <h1>Settings & Security</h1>
      <div className="setting-group">
        <h3>Network Discovery</h3>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Enable mDNS Discovery
        </label>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Enable Bluetooth Discovery
        </label>
      </div>
      <div className="setting-group">
        <h3>Privacy</h3>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Allow Incoming Transfers
        </label>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Show Device Name on LAN
        </label>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Clipboard Sync
        </label>
      </div>
      <div className="setting-group">
        <h3>Security</h3>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Require Pairing for All Transfers
        </label>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Require Receiver Approval
        </label>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Encrypt All Transfers
        </label>
      </div>
      <div className="setting-group">
        <h3>Camera Privacy</h3>
        <label className="setting-item">
          <input type="checkbox" defaultChecked />
          Camera Access for Gestures
        </label>
        <p className="setting-note">
          Camera frames are processed locally for gesture recognition only.
          Video is never transmitted to other devices.
        </p>
      </div>
    </div>
  );
}

export default SettingsScreen;
