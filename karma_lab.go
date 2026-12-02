package main

// ---- synthetic capture ----------------------------------------------------

func kaSynthCapture() []byte {
	karma := []byte{0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}
	legit := []byte{0x00, 0x1a, 0x2b, 0x11, 0x22, 0x33}
	clients := [][]byte{
		{0x3c, 0x07, 0x54, 0xaa, 0xbb, 0xcc},
		{0xf0, 0xdb, 0xf8, 0x44, 0x55, 0x66},
		{0xda, 0xa1, 0x19, 0x77, 0x88, 0x99},
	}
	pnl := []string{"HomeNet", "StarbucksWiFi", "AirportFree", "Office_Guest", "Hotel123", "CorpNet"}
	var frames [][]byte
	for _, cl := range clients {
		for _, s := range pnl {
			frames = append(frames, craftProbeReq(cl, s))
			// KARMA box answers every probe
			frames = append(frames, craftProbeResp(karma, cl, s, 6, false))
		}
	}
	// legit AP answers only its own SSID
	for _, cl := range clients {
		frames = append(frames, craftProbeResp(legit, cl, "CorpNet", 6, true))
	}
	// v1.1: a real WPA3/PMF-required CorpNet beacon, plus a rogue twin that
	// beacons the same SSID on another channel with only WPA2 (downgrade).
	rogue := []byte{0x02, 0xca, 0xfe, 0xba, 0xbe, 0x02}
	for i := 0; i < 3; i++ {
		frames = append(frames, craftBeaconSec(legit, "CorpNet", 6, "WPA3-SAE"))
		frames = append(frames, craftBeaconSec(rogue, "CorpNet", 11, "WPA2-PSK"))
	}
	return craftWrapPcap(frames, DLT_IEEE802_11, 3000)
}
