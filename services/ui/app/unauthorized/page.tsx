"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { getDefaultPath, getStoredSession } from "../../lib/session";

export default function UnauthorizedPage() {
  const [target, setTarget] = useState("/login");

  useEffect(() => {
    const session = getStoredSession();
    setTarget(getDefaultPath(session));
  }, []);

  return (
    <>
      <section className="heroCard">
        <div className="heroContent">
          <div>
            <span className="heroBadge">Access Control</span>
            <h2>Unauthorized page access</h2>
            <p className="muted">
              Your current role is not allowed to access this page.
            </p>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="actionRow">
          <Link className="actionLink" href={target}>
            Go to my workspace
          </Link>

          <Link className="actionLink" href="/login">
            Back to login
          </Link>
        </div>
      </section>
    </>
  );
}
