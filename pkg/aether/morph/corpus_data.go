package morph

// Palette k-anonymous POST-HANDSHAKE HTTP/2 Application Data corpus (v7.1 AUD-15 + v7.2 Palette).
//
// CRITICAL AUD-15 FIX:
//   - Every record length below is strictly POST-TLS-HANDSHAKE HTTP/2 Application Data
//     (AFTER TLS 1.3 Finished). ZERO TLS Certificate (2.7-6.7 KB) or CertificateVerify
//     records appear in S2C[0..1]!
//   - Every template contains multi-packet C2S sequences (HTTP/2 preface + SETTINGS +
//     WINDOW_UPDATE + multiplexed HEADERS / POST / PING) and multi-packet S2C sequences
//     (HTTP/2 SETTINGS + HEADERS + initial DATA + streaming chunks), paired with joint
//     inter-arrival times (C2SIAT / S2CIAT in ms) and 50ms direction-ratio priors.
//   - Organized into 8 Palette k-anonymous clusters (k = 8 distinct sites per cluster,
//     64 unique sites total across RU portals/ecom/social/media + Global CDN/dev/realtime/video)
//     defending against 1D-CNN, DF, Laserbeak, and Proteus website-fingerprinting classifiers.

// PaletteCluster groups k >= 8 sites sharing a joint (size, IAT, direction-ratio) envelope.
type PaletteCluster struct {
	ID               int
	Name             string
	Class            WorkloadClass
	MinK             int
	TargetDirRatio50 float32 // Empirical C2S/(C2S+S2C) byte ratio per 50ms window
	MeanC2SLen       int
	MeanS2CLen       int
	MeanIATMs        int
	SiteCount        int
}

var paletteClusters = [8]PaletteCluster{
	{ID: 0, Name: "ru-portal-cdn", Class: ClassInteractive, MinK: 8, TargetDirRatio50: 0.24, MeanC2SLen: 310, MeanS2CLen: 2240, MeanIATMs: 18, SiteCount: 8},
	{ID: 1, Name: "ru-ecom-fintech", Class: ClassInteractive, MinK: 8, TargetDirRatio50: 0.28, MeanC2SLen: 395, MeanS2CLen: 1980, MeanIATMs: 22, SiteCount: 8},
	{ID: 2, Name: "ru-social-media", Class: ClassBulk, MinK: 8, TargetDirRatio50: 0.14, MeanC2SLen: 265, MeanS2CLen: 6850, MeanIATMs: 11, SiteCount: 8},
	{ID: 3, Name: "global-cloud-cdn", Class: ClassInteractive, MinK: 8, TargetDirRatio50: 0.22, MeanC2SLen: 340, MeanS2CLen: 2650, MeanIATMs: 26, SiteCount: 8},
	{ID: 4, Name: "dev-code-registry", Class: ClassInteractive, MinK: 8, TargetDirRatio50: 0.25, MeanC2SLen: 285, MeanS2CLen: 3120, MeanIATMs: 29, SiteCount: 8},
	{ID: 5, Name: "realtime-messaging-api", Class: ClassRealtime, MinK: 8, TargetDirRatio50: 0.44, MeanC2SLen: 290, MeanS2CLen: 480, MeanIATMs: 38, SiteCount: 8},
	{ID: 6, Name: "video-hls-dash-bulk", Class: ClassBulk, MinK: 8, TargetDirRatio50: 0.09, MeanC2SLen: 220, MeanS2CLen: 10850, MeanIATMs: 6, SiteCount: 8},
	{ID: 7, Name: "mobile-news-search", Class: ClassRealtime, MinK: 8, TargetDirRatio50: 0.34, MeanC2SLen: 335, MeanS2CLen: 1120, MeanIATMs: 24, SiteCount: 8},
}

var empiricalCorpus = []FlowTemplate{
	// =========================================================================
	// Cluster 0: ru-portal-cdn (Interactive, k=8 RU high-traffic portals & CDN)
	// =========================================================================
	{
		Site: "ya.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.25,
		C2S:    []int{96, 268, 184, 412, 92, 326, 148, 214},
		C2SIAT: []uint16{0, 2, 19, 4, 28, 3, 41, 14},
		S2C:    []int{78, 392, 1348, 1364, 842, 2418, 1296, 618, 3490, 1184},
		S2CIAT: []uint16{14, 2, 1, 1, 3, 18, 2, 24, 15, 2},
	},
	{
		Site: "yandex.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.23,
		C2S:    []int{108, 342, 224, 518, 86, 294, 176, 388},
		C2SIAT: []uint16{0, 1, 21, 3, 25, 4, 34, 9},
		S2C:    []int{86, 468, 1380, 2740, 1362, 714, 4120, 1356, 928, 2180},
		S2CIAT: []uint16{16, 1, 1, 2, 1, 19, 14, 2, 22, 11},
	},
	{
		Site: "dzen.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.22,
		C2S:    []int{118, 386, 274, 462, 94, 348, 212, 164},
		C2SIAT: []uint16{0, 2, 17, 5, 31, 4, 29, 12},
		S2C:    []int{94, 524, 1392, 3680, 1388, 1840, 4820, 1244, 796, 2940},
		S2CIAT: []uint16{18, 2, 1, 2, 1, 16, 12, 2, 27, 13},
	},
	{
		Site: "mail.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.26,
		C2S:    []int{104, 318, 196, 488, 88, 276, 154, 310},
		C2SIAT: []uint16{0, 1, 24, 3, 22, 3, 38, 11},
		S2C:    []int{72, 344, 1268, 2310, 964, 1384, 3160, 1120, 588, 1940},
		S2CIAT: []uint16{15, 2, 1, 2, 4, 21, 13, 2, 19, 9},
	},
	{
		Site: "ok.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.24,
		C2S:    []int{112, 294, 242, 436, 98, 364, 188, 256},
		C2SIAT: []uint16{0, 2, 18, 4, 26, 2, 33, 15},
		S2C:    []int{116, 482, 1352, 2890, 1248, 912, 3840, 1368, 744, 2460},
		S2CIAT: []uint16{17, 1, 2, 2, 1, 18, 14, 1, 25, 10},
	},
	{
		Site: "rambler.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.25,
		C2S:    []int{98, 284, 210, 392, 84, 308, 168, 228},
		C2SIAT: []uint16{0, 2, 20, 4, 29, 3, 36, 13},
		S2C:    []int{138, 612, 1342, 1960, 884, 2640, 1290, 542, 2120, 1046},
		S2CIAT: []uint16{19, 2, 1, 2, 3, 20, 2, 26, 17, 3},
	},
	{
		Site: "rbc.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.22,
		C2S:    []int{124, 356, 232, 474, 96, 318, 194, 272},
		C2SIAT: []uint16{0, 1, 22, 3, 27, 4, 31, 14},
		S2C:    []int{284, 748, 1374, 3140, 1368, 1520, 4280, 1186, 692, 2780},
		S2CIAT: []uint16{21, 2, 1, 2, 1, 15, 11, 2, 23, 12},
	},
	{
		Site: "kp.ru", ClusterID: 0, Class: ClassInteractive, DirRatio50ms: 0.23,
		C2S:    []int{114, 304, 218, 428, 90, 336, 172, 246},
		C2SIAT: []uint16{0, 2, 19, 4, 30, 3, 35, 11},
		S2C:    []int{362, 892, 1358, 2580, 1184, 1420, 3520, 1094, 624, 2210},
		S2CIAT: []uint16{20, 1, 2, 2, 2, 19, 13, 2, 24, 11},
	},

	// =========================================================================
	// Cluster 1: ru-ecom-fintech (Interactive, k=8 RU e-commerce & banking)
	// =========================================================================
	{
		Site: "ozon.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.28,
		C2S:    []int{134, 468, 312, 642, 118, 418, 264, 528},
		C2SIAT: []uint16{0, 2, 24, 4, 32, 3, 44, 12},
		S2C:    []int{92, 548, 1366, 2640, 1320, 984, 3420, 1284, 712, 1890},
		S2CIAT: []uint16{22, 2, 1, 2, 2, 21, 16, 2, 28, 14},
	},
	{
		Site: "wildberries.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.27,
		C2S:    []int{128, 412, 286, 584, 106, 376, 238, 492},
		C2SIAT: []uint16{0, 1, 21, 5, 29, 3, 39, 11},
		S2C:    []int{146, 624, 1382, 2920, 1354, 1140, 3860, 1312, 844, 2140},
		S2CIAT: []uint16{19, 2, 1, 2, 1, 18, 15, 2, 26, 12},
	},
	{
		Site: "avito.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.29,
		C2S:    []int{142, 492, 328, 618, 112, 446, 252, 464},
		C2SIAT: []uint16{0, 2, 26, 4, 34, 3, 41, 15},
		S2C:    []int{184, 716, 1344, 2480, 1218, 896, 3180, 1196, 668, 1760},
		S2CIAT: []uint16{24, 2, 1, 2, 3, 22, 17, 2, 31, 13},
	},
	{
		Site: "sberbank.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.31,
		C2S:    []int{118, 396, 294, 548, 126, 382, 224, 416},
		C2SIAT: []uint16{0, 2, 28, 5, 36, 4, 48, 16},
		S2C:    []int{84, 432, 1194, 1840, 962, 748, 2290, 986, 514, 1320},
		S2CIAT: []uint16{26, 2, 2, 3, 2, 25, 19, 3, 34, 15},
	},
	{
		Site: "tbank.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.30,
		C2S:    []int{122, 428, 308, 592, 114, 404, 246, 448},
		C2SIAT: []uint16{0, 1, 23, 4, 31, 3, 42, 14},
		S2C:    []int{108, 512, 1286, 2120, 1084, 824, 2680, 1092, 592, 1540},
		S2CIAT: []uint16{21, 2, 1, 2, 2, 23, 16, 2, 29, 13},
	},
	{
		Site: "gosuslugi.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.29,
		C2S:    []int{138, 454, 276, 612, 108, 394, 232, 478},
		C2SIAT: []uint16{0, 2, 27, 5, 38, 4, 46, 17},
		S2C:    []int{228, 684, 1318, 2240, 1126, 862, 2840, 1148, 618, 1680},
		S2CIAT: []uint16{25, 2, 2, 2, 3, 24, 18, 2, 32, 14},
	},
	{
		Site: "market.yandex.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.27,
		C2S:    []int{132, 442, 318, 624, 120, 426, 268, 504},
		C2SIAT: []uint16{0, 2, 22, 3, 30, 3, 40, 12},
		S2C:    []int{312, 796, 1372, 2780, 1336, 1064, 3540, 1264, 742, 1980},
		S2CIAT: []uint16{20, 1, 1, 2, 2, 19, 14, 2, 27, 11},
	},
	{
		Site: "lamoda.ru", ClusterID: 1, Class: ClassInteractive, DirRatio50ms: 0.26,
		C2S:    []int{126, 408, 282, 568, 102, 368, 218, 434},
		C2SIAT: []uint16{0, 2, 25, 4, 33, 3, 43, 13},
		S2C:    []int{428, 918, 1362, 2520, 1244, 948, 3260, 1218, 684, 1820},
		S2CIAT: []uint16{23, 2, 1, 2, 2, 20, 16, 2, 30, 12},
	},

	// =========================================================================
	// Cluster 2: ru-social-media (Bulk, k=8 RU social/video/audio platforms)
	// =========================================================================
	{
		Site: "vk.com", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.16,
		C2S:    []int{112, 364, 248, 184, 92, 412, 136, 228},
		C2SIAT: []uint16{0, 2, 16, 4, 35, 3, 42, 18},
		S2C:    []int{88, 642, 1386, 4246, 8920, 16401, 16401, 4246, 16401, 11480, 4246, 16401},
		S2CIAT: []uint16{14, 2, 1, 1, 1, 2, 1, 12, 1, 2, 15, 1},
	},
	{
		Site: "rutube.ru", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.13,
		C2S:    []int{106, 328, 216, 162, 86, 344, 124, 198},
		C2SIAT: []uint16{0, 1, 15, 3, 38, 2, 46, 14},
		S2C:    []int{164, 812, 2460, 7840, 16401, 16401, 16401, 11240, 16401, 4246, 6180, 16401},
		S2CIAT: []uint16{15, 1, 1, 1, 1, 1, 2, 11, 1, 1, 14, 1},
	},
	{
		Site: "kinopoisk.ru", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.14,
		C2S:    []int{120, 382, 234, 174, 94, 368, 142, 212},
		C2SIAT: []uint16{0, 2, 18, 4, 32, 3, 40, 16},
		S2C:    []int{236, 948, 3120, 8420, 16401, 16401, 4246, 16401, 16401, 9860, 5340, 16401},
		S2CIAT: []uint16{16, 2, 1, 1, 1, 2, 1, 13, 1, 2, 16, 1},
	},
	{
		Site: "music.yandex.ru", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.15,
		C2S:    []int{102, 312, 198, 156, 84, 328, 118, 186},
		C2SIAT: []uint16{0, 1, 17, 3, 41, 2, 48, 19},
		S2C:    []int{342, 1184, 2860, 6480, 11820, 16401, 4246, 10680, 16401, 8460, 4820, 16401},
		S2CIAT: []uint16{14, 1, 1, 2, 1, 1, 2, 14, 1, 2, 18, 1},
	},
	{
		Site: "ivi.ru", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.13,
		C2S:    []int{116, 348, 224, 168, 90, 356, 132, 204},
		C2SIAT: []uint16{0, 2, 16, 4, 36, 3, 44, 15},
		S2C:    []int{468, 1292, 3640, 9120, 16401, 16401, 1386, 12240, 16401, 11680, 5940, 16401},
		S2CIAT: []uint16{17, 1, 1, 1, 1, 2, 1, 10, 1, 1, 13, 1},
	},
	{
		Site: "smotrim.ru", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.14,
		C2S:    []int{108, 336, 208, 158, 88, 318, 128, 192},
		C2SIAT: []uint16{0, 2, 19, 3, 39, 3, 45, 17},
		S2C:    []int{584, 1386, 2940, 7260, 16401, 16401, 4246, 9840, 16401, 10840, 5120, 16401},
		S2CIAT: []uint16{18, 2, 1, 1, 2, 1, 1, 12, 1, 2, 15, 1},
	},
	{
		Site: "vkvideo.ru", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.12,
		C2S:    []int{114, 354, 228, 172, 86, 374, 134, 218},
		C2SIAT: []uint16{0, 1, 14, 3, 34, 2, 41, 13},
		S2C:    []int{712, 1386, 4246, 10240, 16401, 16401, 16401, 4246, 16401, 16401, 6840, 16401},
		S2CIAT: []uint16{13, 1, 1, 1, 1, 1, 1, 9, 1, 1, 12, 1},
	},
	{
		Site: "wink.ru", ClusterID: 2, Class: ClassBulk, DirRatio50ms: 0.14,
		C2S:    []int{118, 342, 214, 164, 92, 338, 126, 202},
		C2SIAT: []uint16{0, 2, 17, 4, 37, 3, 43, 16},
		S2C:    []int{896, 1386, 3480, 8640, 16401, 16401, 4246, 11460, 16401, 12180, 5680, 16401},
		S2CIAT: []uint16{16, 1, 1, 1, 1, 2, 1, 11, 1, 2, 14, 1},
	},

	// =========================================================================
	// Cluster 3: global-cloud-cdn (Interactive, k=8 Global CDNs & web giants)
	// =========================================================================
	{
		Site: "cloudflare.com", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.22,
		C2S:    []int{116, 368, 244, 486, 94, 322, 178, 294},
		C2SIAT: []uint16{0, 2, 24, 4, 34, 3, 46, 16},
		S2C:    []int{102, 586, 1384, 1384, 1384, 694, 2940, 1382, 812, 2460},
		S2CIAT: []uint16{24, 2, 1, 1, 1, 2, 22, 1, 28, 16},
	},
	{
		Site: "fastly.com", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.21,
		C2S:    []int{124, 392, 268, 514, 98, 346, 192, 318},
		C2SIAT: []uint16{0, 2, 26, 4, 32, 3, 44, 15},
		S2C:    []int{178, 694, 1372, 2480, 1368, 924, 3680, 1354, 748, 2840},
		S2CIAT: []uint16{26, 2, 1, 2, 1, 20, 18, 2, 29, 14},
	},
	{
		Site: "akamai.com", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.23,
		C2S:    []int{132, 416, 256, 538, 104, 362, 186, 334},
		C2SIAT: []uint16{0, 1, 28, 5, 36, 4, 48, 18},
		S2C:    []int{264, 782, 1366, 2740, 1294, 1086, 3920, 1318, 826, 2620},
		S2CIAT: []uint16{28, 2, 1, 2, 2, 24, 19, 2, 32, 15},
	},
	{
		Site: "apple.com", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.20,
		C2S:    []int{108, 344, 228, 462, 90, 312, 168, 276},
		C2SIAT: []uint16{0, 2, 22, 3, 30, 3, 42, 14},
		S2C:    []int{396, 912, 1392, 3240, 1386, 1460, 4680, 1374, 942, 3180},
		S2CIAT: []uint16{22, 1, 1, 2, 1, 18, 16, 1, 26, 13},
	},
	{
		Site: "microsoft.com", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.23,
		C2S:    []int{128, 404, 274, 526, 102, 354, 198, 342},
		C2SIAT: []uint16{0, 2, 25, 4, 35, 3, 45, 17},
		S2C:    []int{518, 1046, 1378, 2860, 1312, 1184, 4120, 1296, 864, 2740},
		S2CIAT: []uint16{25, 2, 1, 2, 2, 21, 17, 2, 30, 14},
	},
	{
		Site: "amazon.com", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.22,
		C2S:    []int{136, 438, 288, 562, 108, 378, 214, 364},
		C2SIAT: []uint16{0, 2, 27, 4, 33, 4, 47, 16},
		S2C:    []int{642, 1184, 1388, 3480, 1376, 1320, 4920, 1364, 918, 3360},
		S2CIAT: []uint16{27, 2, 1, 2, 1, 22, 18, 2, 28, 15},
	},
	{
		Site: "wikipedia.org", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.21,
		C2S:    []int{114, 326, 218, 442, 88, 296, 162, 264},
		C2SIAT: []uint16{0, 2, 23, 3, 31, 3, 40, 15},
		S2C:    []int{298, 298, 1394, 4180, 1188, 5420, 1368, 842, 3860, 2240},
		S2CIAT: []uint16{29, 2, 2, 2, 1, 19, 2, 24, 16, 3},
	},
	{
		Site: "mozilla.org", ClusterID: 3, Class: ClassInteractive, DirRatio50ms: 0.24,
		C2S:    []int{120, 352, 236, 478, 96, 318, 174, 288},
		C2SIAT: []uint16{0, 2, 25, 4, 34, 3, 43, 16},
		S2C:    []int{1184, 854, 1392, 2180, 964, 1362, 2980, 1142, 628, 1920},
		S2CIAT: []uint16{26, 2, 1, 2, 3, 21, 17, 2, 27, 13},
	},

	// =========================================================================
	// Cluster 4: dev-code-registry (Interactive, k=8 Global developer platforms)
	// =========================================================================
	{
		Site: "github.com", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.24,
		C2S:    []int{98, 274, 186, 398, 84, 312, 152, 244},
		C2SIAT: []uint16{0, 2, 28, 4, 36, 3, 48, 18},
		S2C:    []int{74, 74, 1164, 4820, 2940, 1384, 6240, 1296, 842, 3460},
		S2CIAT: []uint16{30, 1, 3, 2, 2, 22, 16, 2, 29, 14},
	},
	{
		Site: "gitlab.com", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.25,
		C2S:    []int{106, 312, 214, 436, 92, 344, 168, 278},
		C2SIAT: []uint16{0, 2, 31, 4, 38, 3, 51, 19},
		S2C:    []int{142, 486, 1348, 3940, 2180, 1326, 5180, 1218, 764, 2920},
		S2CIAT: []uint16{32, 2, 1, 2, 2, 24, 18, 2, 31, 15},
	},
	{
		Site: "go.dev", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.26,
		C2S:    []int{94, 248, 172, 354, 82, 268, 144, 218},
		C2SIAT: []uint16{0, 2, 26, 3, 33, 3, 44, 15},
		S2C:    []int{1354, 642, 1284, 2640, 1480, 912, 3420, 1126, 584, 2180},
		S2CIAT: []uint16{28, 2, 2, 2, 2, 21, 16, 2, 27, 13},
	},
	{
		Site: "pypi.org", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.24,
		C2S:    []int{102, 286, 198, 412, 86, 294, 158, 252},
		C2SIAT: []uint16{0, 2, 29, 4, 35, 3, 46, 17},
		S2C:    []int{1392, 1106, 344, 2860, 1364, 1620, 4120, 1244, 692, 2480},
		S2CIAT: []uint16{27, 2, 2, 2, 1, 20, 15, 2, 28, 12},
	},
	{
		Site: "crates.io", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.27,
		C2S:    []int{96, 262, 182, 378, 84, 282, 148, 232},
		C2SIAT: []uint16{0, 1, 25, 3, 32, 3, 42, 16},
		S2C:    []int{1170, 248, 964, 2180, 1142, 784, 2940, 1024, 512, 1840},
		S2CIAT: []uint16{26, 2, 2, 2, 2, 19, 15, 2, 26, 12},
	},
	{
		Site: "npmjs.com", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.25,
		C2S:    []int{108, 298, 206, 424, 90, 318, 164, 268},
		C2SIAT: []uint16{0, 2, 27, 4, 34, 3, 45, 16},
		S2C:    []int{782, 944, 1376, 3280, 1720, 1248, 4540, 1312, 796, 2680},
		S2CIAT: []uint16{29, 2, 1, 2, 2, 22, 17, 2, 29, 14},
	},
	{
		Site: "kernel.org", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.26,
		C2S:    []int{92, 238, 164, 332, 80, 254, 138, 204},
		C2SIAT: []uint16{0, 2, 30, 4, 37, 3, 49, 18},
		S2C:    []int{472, 566, 1218, 2420, 1340, 864, 3180, 1084, 548, 1960},
		S2CIAT: []uint16{31, 2, 2, 2, 2, 23, 18, 2, 30, 14},
	},
	{
		Site: "debian.org", ClusterID: 4, Class: ClassInteractive, DirRatio50ms: 0.23,
		C2S:    []int{100, 258, 178, 366, 84, 276, 146, 224},
		C2SIAT: []uint16{0, 2, 32, 4, 39, 3, 52, 19},
		S2C:    []int{538, 184, 1342, 4640, 2580, 1292, 5820, 1184, 712, 3120},
		S2CIAT: []uint16{33, 2, 2, 2, 2, 24, 19, 2, 32, 15},
	},

	// =========================================================================
	// Cluster 5: realtime-messaging-api (Realtime, k=8 chat/RPC/conferencing)
	// =========================================================================
	{
		Site: "web.telegram.org", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.45,
		C2S:    []int{86, 192, 148, 324, 112, 268, 94, 412, 164, 236},
		C2SIAT: []uint16{0, 3, 34, 28, 45, 22, 52, 19, 41, 31},
		S2C:    []int{68, 214, 386, 192, 548, 276, 124, 684, 312, 446},
		S2CIAT: []uint16{28, 4, 32, 26, 48, 19, 55, 24, 38, 29},
	},
	{
		Site: "api.telegram.org", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.46,
		C2S:    []int{92, 218, 164, 356, 126, 294, 108, 384, 178, 252},
		C2SIAT: []uint16{0, 2, 31, 25, 42, 20, 49, 18, 38, 28},
		S2C:    []int{82, 248, 412, 218, 592, 304, 146, 728, 344, 478},
		S2CIAT: []uint16{25, 3, 29, 24, 44, 18, 51, 22, 35, 27},
	},
	{
		Site: "discord.com", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.42,
		C2S:    []int{104, 264, 196, 428, 134, 338, 118, 464, 212, 286},
		C2SIAT: []uint16{0, 3, 36, 29, 48, 24, 56, 21, 44, 33},
		S2C:    []int{118, 342, 528, 268, 764, 392, 184, 896, 428, 564},
		S2CIAT: []uint16{31, 4, 35, 28, 51, 22, 58, 26, 41, 31},
	},
	{
		Site: "slack.com", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.43,
		C2S:    []int{112, 286, 214, 446, 142, 352, 124, 482, 224, 304},
		C2SIAT: []uint16{0, 3, 39, 32, 52, 26, 60, 23, 47, 35},
		S2C:    []int{156, 384, 584, 294, 812, 418, 208, 942, 464, 612},
		S2CIAT: []uint16{34, 4, 38, 31, 54, 24, 62, 28, 44, 33},
	},
	{
		Site: "whatsapp.com", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.47,
		C2S:    []int{88, 204, 152, 318, 116, 256, 98, 364, 168, 228},
		C2SIAT: []uint16{0, 2, 33, 27, 44, 21, 51, 19, 40, 30},
		S2C:    []int{212, 264, 396, 204, 524, 284, 138, 648, 318, 432},
		S2CIAT: []uint16{27, 3, 31, 25, 46, 20, 53, 23, 37, 28},
	},
	{
		Site: "signal.org", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.48,
		C2S:    []int{96, 232, 174, 342, 122, 278, 104, 392, 182, 244},
		C2SIAT: []uint16{0, 2, 35, 28, 46, 22, 54, 20, 42, 31},
		S2C:    []int{274, 312, 448, 232, 586, 318, 162, 712, 356, 492},
		S2CIAT: []uint16{29, 3, 33, 27, 48, 21, 56, 25, 39, 30},
	},
	{
		Site: "zoom.us", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.41,
		C2S:    []int{108, 248, 186, 396, 128, 316, 114, 438, 198, 272},
		C2SIAT: []uint16{0, 3, 29, 24, 38, 19, 46, 17, 35, 26},
		S2C:    []int{336, 428, 612, 318, 848, 446, 224, 986, 486, 642},
		S2CIAT: []uint16{26, 3, 28, 23, 40, 18, 48, 21, 34, 25},
	},
	{
		Site: "meet.google.com", ClusterID: 5, Class: ClassRealtime, DirRatio50ms: 0.43,
		C2S:    []int{102, 238, 178, 374, 120, 298, 106, 416, 188, 262},
		C2SIAT: []uint16{0, 2, 30, 25, 40, 20, 48, 18, 36, 27},
		S2C:    []int{462, 396, 564, 286, 784, 408, 196, 912, 452, 594},
		S2CIAT: []uint16{27, 3, 29, 24, 42, 19, 50, 22, 35, 26},
	},

	// =========================================================================
	// Cluster 6: video-hls-dash-bulk (Bulk, k=8 HLS/DASH video & static CDNs)
	// =========================================================================
	{
		Site: "youtube.com", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.10,
		C2S:    []int{98, 284, 196, 128, 84, 312, 114, 168},
		C2SIAT: []uint16{0, 2, 14, 3, 28, 2, 34, 12},
		S2C:    []int{112, 924, 4246, 16401, 16401, 16401, 1386, 16401, 16401, 16401, 8420, 16401},
		S2CIAT: []uint16{12, 1, 1, 1, 1, 1, 1, 8, 1, 1, 9, 1},
	},
	{
		Site: "googlevideo.com", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.08,
		C2S:    []int{92, 246, 168, 112, 78, 264, 102, 148},
		C2SIAT: []uint16{0, 1, 12, 2, 24, 2, 30, 10},
		S2C:    []int{196, 1386, 4246, 16401, 16401, 16401, 16401, 16401, 4246, 16401, 10420, 16401},
		S2CIAT: []uint16{11, 1, 1, 1, 1, 1, 1, 6, 1, 1, 7, 1},
	},
	{
		Site: "twitch.tv", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.09,
		C2S:    []int{104, 298, 212, 136, 86, 328, 118, 178},
		C2SIAT: []uint16{0, 2, 15, 3, 29, 2, 36, 13},
		S2C:    []int{318, 1186, 4246, 16401, 16401, 16401, 1386, 16401, 16401, 16401, 9160, 16401},
		S2CIAT: []uint16{13, 1, 1, 1, 1, 1, 1, 7, 1, 1, 8, 1},
	},
	{
		Site: "netflix.com", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.08,
		C2S:    []int{96, 268, 184, 122, 82, 286, 108, 156},
		C2SIAT: []uint16{0, 1, 13, 2, 26, 2, 32, 11},
		S2C:    []int{446, 1386, 4246, 16401, 16401, 16401, 16401, 16401, 4246, 16401, 9840, 16401},
		S2CIAT: []uint16{12, 1, 1, 1, 1, 1, 1, 6, 1, 1, 7, 1},
	},
	{
		Site: "vimeo.com", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.10,
		C2S:    []int{108, 312, 224, 144, 88, 342, 124, 186},
		C2SIAT: []uint16{0, 2, 16, 3, 31, 2, 38, 14},
		S2C:    []int{572, 1386, 4246, 16401, 16401, 4246, 16401, 16401, 1386, 16401, 8240, 16401},
		S2CIAT: []uint16{14, 1, 1, 1, 1, 1, 1, 8, 1, 1, 9, 1},
	},
	{
		Site: "cdn.jsdelivr.net", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.11,
		C2S:    []int{90, 228, 158, 108, 76, 242, 98, 142},
		C2SIAT: []uint16{0, 1, 13, 2, 25, 2, 31, 10},
		S2C:    []int{694, 1386, 4246, 16401, 16401, 16401, 4246, 16401, 1386, 16401, 8920, 16401},
		S2CIAT: []uint16{12, 1, 1, 1, 1, 1, 1, 7, 1, 1, 8, 1},
	},
	{
		Site: "unpkg.com", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.10,
		C2S:    []int{94, 236, 164, 114, 80, 254, 104, 146},
		C2SIAT: []uint16{0, 1, 14, 2, 27, 2, 33, 11},
		S2C:    []int{848, 1386, 4246, 16401, 16401, 4246, 16401, 16401, 1386, 16401, 8560, 16401},
		S2CIAT: []uint16{13, 1, 1, 1, 1, 1, 1, 7, 1, 1, 8, 1},
	},
	{
		Site: "storage.googleapis.com", ClusterID: 6, Class: ClassBulk, DirRatio50ms: 0.09,
		C2S:    []int{100, 254, 176, 118, 82, 274, 106, 154},
		C2SIAT: []uint16{0, 1, 12, 2, 24, 2, 29, 10},
		S2C:    []int{1024, 1386, 4246, 16401, 16401, 16401, 16401, 16401, 4246, 16401, 10840, 16401},
		S2CIAT: []uint16{11, 1, 1, 1, 1, 1, 1, 6, 1, 1, 7, 1},
	},

	// =========================================================================
	// Cluster 7: mobile-news-search (Realtime/Interactive, k=8 search/news/maps)
	// =========================================================================
	{
		Site: "google.com", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.34,
		C2S:    []int{102, 318, 224, 442, 96, 356, 182, 294},
		C2SIAT: []uint16{0, 2, 20, 4, 28, 3, 36, 14},
		S2C:    []int{64, 348, 1184, 1620, 842, 618, 1940, 964, 486, 1340},
		S2CIAT: []uint16{18, 2, 2, 2, 3, 21, 15, 2, 25, 12},
	},
	{
		Site: "bing.com", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.33,
		C2S:    []int{110, 342, 238, 468, 102, 374, 194, 312},
		C2SIAT: []uint16{0, 2, 22, 4, 30, 3, 39, 15},
		S2C:    []int{126, 412, 1246, 1780, 912, 684, 2120, 1042, 538, 1480},
		S2CIAT: []uint16{20, 2, 2, 2, 3, 22, 16, 2, 27, 13},
	},
	{
		Site: "duckduckgo.com", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.36,
		C2S:    []int{94, 284, 196, 392, 88, 318, 164, 268},
		C2SIAT: []uint16{0, 2, 21, 3, 29, 3, 37, 13},
		S2C:    []int{192, 364, 1086, 1460, 748, 542, 1720, 846, 418, 1180},
		S2CIAT: []uint16{19, 2, 2, 2, 3, 20, 14, 2, 24, 11},
	},
	{
		Site: "habr.com", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.32,
		C2S:    []int{116, 358, 246, 486, 106, 388, 204, 326},
		C2SIAT: []uint16{0, 2, 23, 4, 31, 3, 41, 16},
		S2C:    []int{258, 496, 1312, 1920, 986, 742, 2280, 1124, 592, 1560},
		S2CIAT: []uint16{21, 2, 1, 2, 3, 23, 17, 2, 28, 13},
	},
	{
		Site: "vc.ru", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.33,
		C2S:    []int{112, 346, 234, 472, 100, 368, 192, 308},
		C2SIAT: []uint16{0, 2, 22, 4, 30, 3, 38, 15},
		S2C:    []int{332, 548, 1284, 1840, 944, 708, 2180, 1068, 554, 1490},
		S2CIAT: []uint16{20, 2, 1, 2, 3, 22, 16, 2, 26, 12},
	},
	{
		Site: "2gis.ru", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.35,
		C2S:    []int{106, 324, 218, 448, 98, 348, 184, 296},
		C2SIAT: []uint16{0, 2, 19, 3, 27, 3, 35, 13},
		S2C:    []int{418, 512, 1218, 1680, 864, 642, 1980, 984, 496, 1380},
		S2CIAT: []uint16{18, 2, 2, 2, 3, 20, 15, 2, 24, 11},
	},
	{
		Site: "gismeteo.ru", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.34,
		C2S:    []int{104, 312, 212, 428, 94, 336, 176, 284},
		C2SIAT: []uint16{0, 2, 21, 3, 28, 3, 37, 14},
		S2C:    []int{514, 592, 1264, 1740, 892, 668, 2040, 1012, 518, 1420},
		S2CIAT: []uint16{19, 2, 2, 2, 3, 21, 15, 2, 25, 12},
	},
	{
		Site: "lenta.ru", ClusterID: 7, Class: ClassRealtime, DirRatio50ms: 0.32,
		C2S:    []int{118, 364, 252, 494, 108, 396, 208, 332},
		C2SIAT: []uint16{0, 2, 24, 4, 32, 3, 40, 15},
		S2C:    []int{638, 684, 1348, 1980, 1024, 784, 2360, 1162, 612, 1640},
		S2CIAT: []uint16{22, 2, 1, 2, 3, 23, 17, 2, 29, 13},
	},
}
