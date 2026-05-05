# SignalK-Java Repository Research

## Summary
The `signalk-java` repository is an **archived, unmaintained Java-based Signal K server** installer package for maritime vessel data management and chart visualization. The `mapcache/` directory contains map tiles and HTML files that **ARE actively served to real users** as part of the web interface for nautical chart display and navigation.

---

## 1. Purpose of the signalk-static/mapcache/ Directory

The `mapcache/` directory is a **chart cache storage system** containing:

### Structure:
```
signalk-static/mapcache/
├── WORLD/           # Base world map tiles and viewers
│   ├── 0/, 1/, 2/, 3/, 4/    # Zoom level directories with map tiles
│   ├── openlayers.html        # Interactive map viewer (HTML)
│   ├── googlemaps.html        # Google Maps viewer variant
│   ├── tilemapresource.xml    # TMS (Tile Map Service) configuration
│   └── freeboard.txt          # Freeboard reference
└── WORLD1/          # Alternative/backup world map cache
```

### Purpose:
- **Offline nautical chart storage** - Contains pre-cached map tiles for display without internet
- **Custom chart upload location** - Users can upload processed nautical charts (BSB/KAP format)
- **Web-based map visualization** - Hosts HTML files for browser-based chart viewing
- **Tile-based mapping support** - Uses TMS standard for tile delivery

---

## 2. Are HTML Files Actually Served to Users?

**YES - Actively served to real users** ✓

### Evidence:

1. **Web Interface Integration**:
   - The README explicitly states: "Upload your charts using the 'Upload Charts' button in the 'Manage Server' tab"
   - Charts are uploaded as ZIP files from the freeboard-installer tool
   - System serves these charts through the web interface at `https://[server-ip]:8443`

2. **openlayers.html Content**:
   - **Interactive map viewer** with multiple layers:
     - Google Maps (Streets, Satellite, Hybrid, Terrain)
     - Bing Virtual Earth (Roads, Aerial, Hybrid)
     - Yahoo Maps
     - OpenStreetMap
     - Custom TMS overlay for user-uploaded charts
   - Full-featured controls: layer switcher, pan/zoom, mouse position tracking
   - Dynamically loads tiles from local cache and online sources

3. **User-Facing Features**:
   - Charts tab in the Manage Server interface for chart management
   - Charts dropdown in the chart plotter UI (top-right button)
   - Real-time chart switching and display

4. **Production Workflow**:
   ```
   User uploads chart via Upload Charts button
            ↓
   Freeboard-installer converts BSB/KAP to map tiles
            ↓
   ZIP extracted to /home/pi/freeboard/mapcache/[ChartName]/
            ↓
   openlayers.html displays tiles via web browser
            ↓
   Charts available in chart list dropdown
   ```

---

## 3. Repository Maintenance Status: ARCHIVED ❌

### Status Details:

**signalk-java Repository:**
- 🔴 **Archived**: December 13, 2021
- **Read-only**: Cannot accept new changes
- Last update: 5 years ago (2021)
- Status message: "This software is no longer under active development. New maintainer required."

**Underlying artemis-server:**
- 🔴 **Also Archived**: January 21, 2021
- Status: "This software is no longer under active development"
- Last meaningful update: 6 years ago (2020)

### Community Status:
- 6 forks across the ecosystem
- Limited (5) core contributors
- 7 stars on signalk-java
- No active issue resolution
- No pull request activity

---

## 4. What signalk-java Does (README & Documentation Summary)

### Primary Purpose:
**Java-based Signal K master server** - A standardized protocol server for vessel data (navigation, environment, propulsion, etc.)

### Key Components:

**Inputs/Data Sources:**
- NMEA 0183 (GPS, navigation sensors)
- CANbus (N2K/NMEA 2000)
- Signal K delta and full format
- Serial, TCP, UDP, HTTP, WebSocket protocols

**Core Features:**
- **Real-time vessel data management** - Position, depth, speed, wind, weather
- **Web-based management interface** - Dashboard at `https://localhost:8443`
- **Chart/map display** - Offline nautical charts with browser viewer
- **App management** - Install apps like Freeboard-SK, Instrument Panel, SKWiz, Kip
- **Time-series database** - InfluxDB integration for data history
- **User authentication** - Role-based access control
- **REST API** - `/signalk/v1/api` endpoints
- **WebSocket streaming** - Real-time data subscription

### Web Interface Tabs:
1. **Manage Apps** - Install/manage maritime applications
2. **Manage Server** - Configuration, users, logging, **chart uploads**
3. **Signal K API** - Direct data access
4. **Docs** - Swagger/OpenAPI documentation

---

## 5. Configuration & Code Evidence

### Static Files Served:
The `signalk-static/` directory contains the complete web application:
```
signalk-static/
├── index.html          # Main UI entry point
├── login.html          # Authentication page
├── css/                # Stylesheets
├── js/                 # JavaScript for web interface
├── config/             # Configuration UI
├── docs/               # Swagger API documentation
├── fonts/              # Web fonts (FontAwesome)
├── mapcache/           # **Chart tiles and viewers**
└── skwiz/              # SKWiz app (submodule)
```

### How Files Are Used:

1. **artemis-server** (Java backend) serves:
   - REST API endpoints
   - WebSocket data streams
   - Static files from `signalk-static/`

2. **Chart Serving Process**:
   - User uploads chart ZIP via web UI
   - Server extracts to `mapcache/[chartname]/`
   - Artemis serves files as static resources
   - Browser loads `openlayers.html`
   - JavaScript fetches tiles from local cache
   - Interactive map displays to end user

3. **Development Setup** (from pom.xml):
   - Maven-based Java project
   - Main class: `nz.co.fortytwo.signalk.artemis.server.ArtemisServer`
   - Packages with SignalK specification
   - Targets Raspberry Pi and Linux deployment

---

## 6. Architecture & Deployment

### Deployment Target:
- **Raspberry Pi** (primary) - Easy setup with `setup_raspbian.sh` script
- **Linux PCs** - Debian-based systems
- **Windows** - Manual setup required

### Service Architecture:
- **Frontend**: Browser-based web interface (HTML/CSS/JS in `signalk-static/`)
- **Backend**: Java 11+ with GraalVM JavaScript support
- **Message Bus**: Apache ActiveMQ Artemis (async messaging)
- **Data Storage**: InfluxDB time-series database
- **Transport**: HTTPS/TLS (self-signed by default), WebSockets

### File Serving:
- Static web files served over HTTPS on port 8443
- All `signalk-static/` content publicly accessible
- Chart tiles served dynamically from `mapcache/` directories
- OpenLayers.html viewed in browser with local tile access

---

## 7. Security Implications

### Default Credentials:
- Username: `admin`
- Password: `admin`
- ⚠️ **Clearly insecure** - First thing admins should change

### HTTPS Enforcement:
- Self-signed certificates by default
- Browsers show trust warnings (safe to ignore for local/private networks)
- Can be disabled but not recommended

---

## Conclusion

| Aspect | Finding |
|--------|---------|
| **Purpose of mapcache/** | Cached map tiles for offline nautical chart display |
| **HTML files served to users?** | **YES** - actively served via web interface |
| **Repository status** | **ARCHIVED** - No longer maintained (since Dec 2021) |
| **Security** | Read-only on GitHub; project needs new maintainer |
| **User-facing interface** | Browser-based web UI with interactive chart viewer |
| **Production use** | Was used for maritime vessel data & navigation systems |

The mapcache directory is a **fully functional, user-facing component** of a production maritime software system, not just cached/unused files. However, the project is abandoned and not receiving updates or security patches.
