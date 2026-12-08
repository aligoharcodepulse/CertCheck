import { NavLink, Route, Routes } from "react-router-dom";
import Home from "./pages/Home";
import UploadPage from "./pages/UploadPage";
import ScanPage from "./pages/ScanPage";
import HistoryPage from "./pages/HistoryPage";

export default function App() {
  return (
    <>
      <nav className="navbar navbar-expand navbar-cc">
        <div className="container">
          <span className="navbar-brand fw-bold">CertCheck</span>
          <div className="navbar-nav">
            <NavLink className="nav-link" to="/" end>Home</NavLink>
            <NavLink className="nav-link" to="/upload">Upload</NavLink>
            <NavLink className="nav-link" to="/scan">Live scan</NavLink>
            <NavLink className="nav-link" to="/history">History</NavLink>
          </div>
        </div>
      </nav>

      <main className="container py-4">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/upload" element={<UploadPage />} />
          <Route path="/scan" element={<ScanPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="*" element={<p>Page not found.</p>} />
        </Routes>
      </main>
    </>
  );
}