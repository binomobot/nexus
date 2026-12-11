function GestureScreen() {
  const [gesture, setGesture] = useState<string>('None');
  const [sensitivity, setSensitivity] = useState(0.7);

  return (
    <div className="screen gesture">
      <h1>Gesture Studio</h1>
      <div className="camera-preview">
        <div className="camera-frame">
          <div className="gesture-indicator">
            <span className="label">Current:</span>
            <span className="value">{gesture}</span>
          </div>
          <div className="camera-placeholder">Camera Preview</div>
        </div>
      </div>
      <div className="controls">
        <div className="control-group">
          <label>Sensitivity</label>
          <input
            type="range"
            min="0"
            max="1"
            step="0.1"
            value={sensitivity}
            onChange={(e) => setSensitivity(parseFloat(e.target.value))}
          />
        </div>
        <div className="gesture-list">
          <div className="gesture-item">
            <span>👊 Closed Fist</span>
            <span>Grab / Select</span>
          </div>
          <div className="gesture-item">
            <span>🖐️ Open Palm</span>
            <span>Release / Initiate</span>
          </div>
          <div className="gesture-item">
            <span>👉 Pointing</span>
            <span>Select Device</span>
          </div>
          <div className="gesture-item">
            <span>🤏 Pinch</span>
            <span>Confirm</span>
          </div>
          <div className="gesture-item">
            <span>👋 Swipe</span>
            <span>Navigate</span>
          </div>
        </div>
      </div>
    </div>
  );
}

export default GestureScreen;
