import React from "react";
import ReactDOM from "react-dom/client";
import WebDeObPage from "./components/WebDeObPage";
import "./styles.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <div className="frame" style={{ height: "100dvh" }}>
      <header className="topbar"><strong>WebDeOb</strong></header>
      <div className="body"><WebDeObPage /></div>
    </div>
  </React.StrictMode>
);
