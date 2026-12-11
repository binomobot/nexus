# Product requirements — NEXUS AirShare (MVP)

Source of truth for the first release. These requirements come from the NEXUS vision document; nothing here is implemented yet.

## Core experience

Nearby devices appear automatically in the NEXUS interface. Content is shared through natural hand gestures instead of manual folder browsing, copy/paste, messaging apps, or complicated connection settings.

Five gestures:
1. Closed fist — grab/select content or enter sharing mode.
2. Open palm — release or initiate the selected sharing workflow.
3. Pointing — select a destination device in the interface.
4. Pinch — confirm the selected device or action.
5. Swipe — navigate between devices or interface elements.

## Supported content (MVP stage 1)

Individual files, then multiple files and entire folders; text and images; clipboard added later in a controlled stage. Preserve folder structures and file metadata where practical.

## Automatic device discovery

Compatible devices discovered automatically on the local network. Initially Windows computers on the same LAN. Displayed info: device name, operating system, connection status, availability, supported capabilities, trust/pairing status. Unknown devices must not receive private data automatically.

## Gesture system requirements

- Live camera feedback (processed locally; video never transmitted to other devices)
- Gesture stabilization
- Confidence thresholds
- Configurable sensitivity
- Prevention of accidental gestures
- Gesture cooldowns
- Clear indication of the currently recognized gesture
- Mouse and keyboard alternatives
- Sharing target and action always made clear before transfer

## Transfers

- Direct encrypted file transfer between devices
- File and folder sharing
- Transfer progress, speed, cancellation, error feedback
- Reliable interruption recovery and resumption
- Integrity verification using file hashes
- Receiver approval and rejection of incoming transfers

## Security

- Mutual device authentication
- Secure pairing through QR code or short verification code
- Explicit confirmation from both devices when establishing trust
- Encrypted communication (TLS 1.3)
- Permission-based sharing
- Receiver approval for incoming transfers
- Trusted-device management and revocation
- File integrity verification
- Secure temporary-file handling, safe cancellation and cleanup
- Validation of incoming file paths; protection against path traversal and malicious filenames
- Rate limits and sensible connection timeouts
- No unrestricted remote filesystem access
- No silent access to cameras, microphones, files, or clipboards
- Secure defaults throughout

## Required screens

1. AirShare Home — discovered devices, trusted devices, connection status
2. Gesture Studio — camera preview, gesture feedback, sensitivity controls, camera privacy settings
3. Transfer Center — active/completed transfers, speed, progress, errors, retry, resume
4. Device Manager — nearby devices, paired devices, trust management, permissions
5. Settings and Security — network discovery, privacy, clipboard permissions, receiving preferences, security settings

## Data rules

No fake device information or fabricated transfer progress in the application. Clearly labeled mock data only in design prototypes.

## Acceptance gates (observed, not claimed)

- Two Windows PCs on the same LAN discover each other
- Unknown devices cannot access protected resources
- Pairing requires authorization from both devices
- Transfers are encrypted
- Corrupted transfers are rejected
- Interrupted transfers can recover/resume
- Gesture recognition does not trigger accidental transfers
- Receiver can reject an incoming transfer
