function TransferScreen() {
  const [transfers, setTransfers] = useState<any[]>([]);

  return (
    <div className="screen transfer">
      <h1>Transfer Center</h1>
      <div className="transfer-list">
        <div className="transfer-header">
          <span>File</span>
          <span>Size</span>
          <span>Progress</span>
          <span>Status</span>
          <span>Action</span>
        </div>
        {transfers.length === 0 ? (
          <div className="empty">No transfers</div>
        ) : (
          transfers.map((t: any) => (
            <div key={t.transfer_id} className="transfer-row">
              <span className="file-name">{t.file_name}</span>
              <span className="file-size">{t.file_size} bytes</span>
              <div className="progress-bar">
                <div
                  className="progress-fill"
                  style={{ width: `${t.progress}%` }}
                />
              </div>
              <span className="status">{t.status}</span>
              <button className="btn-cancel">Cancel</button>
            </div>
          ))}
        )}
      </div>
    </div>
  );
}

export default TransferScreen;
