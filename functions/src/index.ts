import * as admin from "firebase-admin";
import {onCall, CallableRequest, HttpsError} from "firebase-functions/v2/https";
import {geohashForLocation} from "geofire-common";
import crypto from "crypto";

admin.initializeApp();
const db = admin.firestore();

/**
 * Hash a plaintext string into a Firestore-safe sha256 digest
 * @param {string} input - The input string to hash
 * @return {string} The SHA256 hash with prefix
 */
function sha256(input: string): string {
  const hash = crypto.createHash("sha256").update(input.trim()).digest("hex");
  return "sha256:" + hash;
}

/**
 * Require that the caller is an authenticated admin
 * @param {CallableRequest} request - The callable request object
 */
function requireAdmin(request: CallableRequest): void {
  if (!request.auth?.token?.admin) {
    throw new HttpsError("permission-denied", "Admins only");
  }
}

// -----------------------------
// Types
// -----------------------------
type UnknownRecord = Record<string, unknown>;

type GameRequest = {
  gameId?: string;
  payload: UnknownRecord;
};

type BoxRequest = {
  gameId: string;
  boxId?: string;
  payload: UnknownRecord & {
    lat: number;
    lng: number;
  };
};

type PuzzleRequest = {
  gameId: string;
  puzzleId?: string;
  payload: UnknownRecord & {
    solution?: string | null;
  };
};

// -----------------------------
// Functions
// -----------------------------

/**
 * Create or update a Game document
 */
export const upsertGame = onCall(
  async (request: CallableRequest<GameRequest>) => {
    requireAdmin(request);

    const {gameId, payload} = request.data;
    const games = db.collection("games");
    const ref = gameId ? games.doc(gameId) : games.doc();

    await ref.set(
      {
        ...payload,
        createdAt: admin.firestore.FieldValue.serverTimestamp(),
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      {merge: true}
    );

    return {id: ref.id};
  }
);

/**
 * Create or update a Box document under a Game
 */
export const upsertBox = onCall(
  async (request: CallableRequest<BoxRequest>) => {
    requireAdmin(request);

    const {gameId, boxId, payload} = request.data;
    const {lat, lng, ...rest} = payload;

    if (typeof lat !== "number" || typeof lng !== "number") {
      throw new HttpsError("invalid-argument", "Missing lat/lng coordinates");
    }

    const gh = geohashForLocation([lat, lng]);
    const boxes = db.collection(`games/${gameId}/boxes`);
    const ref = boxId ? boxes.doc(boxId) : boxes.doc();

    await ref.set(
      {
        ...rest,
        lat,
        lng,
        geohash: gh,
        createdAt: admin.firestore.FieldValue.serverTimestamp(),
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      {merge: true}
    );

    return {id: ref.id};
  }
);

/**
 * Create or update a Puzzle document under a Game
 */
export const upsertPuzzle = onCall(
  async (request: CallableRequest<PuzzleRequest>) => {
    requireAdmin(request);

    const {gameId, puzzleId, payload} = request.data;
    const {solution, ...rest} = payload;

    const toSave: UnknownRecord = {...rest};

    if (typeof solution === "string" && solution.trim().length > 0) {
      toSave.solutionHash = sha256(solution);
      // never store plaintext solution
    }

    const puzzles = db.collection(`games/${gameId}/puzzles`);
    const ref = puzzleId ? puzzles.doc(puzzleId) : puzzles.doc();

    await ref.set(
      {
        ...toSave,
        createdAt: admin.firestore.FieldValue.serverTimestamp(),
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      },
      {merge: true}
    );

    return {id: ref.id};
  }
);

/**
 * Set admin custom claim for a user
 * Can be called by existing admins or during initial setup
 */
export const setAdminClaim = onCall(
  async (request: CallableRequest<{email: string}>) => {
    const {email} = request.data;

    // Initial setup: allow specific emails for first admin
    const initialAdminEmails = [
      "ricardo.desousa96@gmail.com",
    ];

    // Check if this is initial setup or admin-to-admin promotion
    const isInitialSetup = initialAdminEmails.includes(email);
    const isExistingAdmin = request.auth?.token?.admin === true;

    if (!isInitialSetup && !isExistingAdmin) {
      throw new HttpsError(
        "permission-denied",
        "Only existing admins can promote users to admin"
      );
    }

    try {
      const user = await admin.auth().getUserByEmail(email);

      await admin.auth().setCustomUserClaims(user.uid, {
        admin: true,
        promotedAt: new Date().toISOString(),
        promotedBy: request.auth?.uid || "system",
      });

      // Log the promotion for audit
      await db.collection("adminAudit").add({
        action: "ADMIN_PROMOTED",
        targetEmail: email,
        targetUid: user.uid,
        promotedBy: request.auth?.uid || "system",
        timestamp: admin.firestore.FieldValue.serverTimestamp(),
      });

      return {
        success: true,
        message: `Admin privileges granted to ${email}`,
        uid: user.uid,
      };
    } catch (error) {
      throw new HttpsError("internal", `Error setting admin claim: ${error}`);
    }
  }
);

/**
 * Remove admin privileges from a user
 * Can only be called by other admins
 */
export const removeAdminClaim = onCall(
  async (request: CallableRequest<{email: string}>) => {
    requireAdmin(request);

    const {email} = request.data;

    try {
      const user = await admin.auth().getUserByEmail(email);

      // Prevent self-demotion
      if (user.uid === request.auth?.uid) {
        throw new HttpsError(
          "permission-denied",
          "Cannot remove your own admin privileges"
        );
      }

      await admin.auth().setCustomUserClaims(user.uid, {
        admin: false,
        demotedAt: new Date().toISOString(),
        demotedBy: request.auth?.uid,
      });

      // Log the demotion for audit
      await db.collection("adminAudit").add({
        action: "ADMIN_DEMOTED",
        targetEmail: email,
        targetUid: user.uid,
        demotedBy: request.auth?.uid,
        timestamp: admin.firestore.FieldValue.serverTimestamp(),
      });

      return {
        success: true,
        message: `Admin privileges removed from ${email}`,
        uid: user.uid,
      };
    } catch (error) {
      throw new HttpsError("internal", `Error removing admin claim: ${error}`);
    }
  }
);

/**
 * List all admin users
 * Can only be called by admins
 */
export const listAdmins = onCall(
  async (request: CallableRequest) => {
    requireAdmin(request);

    try {
      const listUsersResult = await admin.auth().listUsers();
      const admins = listUsersResult.users
        .filter((user) => user.customClaims?.admin === true)
        .map((user) => ({
          uid: user.uid,
          email: user.email,
          displayName: user.displayName,
          creationTime: user.metadata.creationTime,
          lastSignInTime: user.metadata.lastSignInTime,
          promotedAt: user.customClaims?.promotedAt,
          promotedBy: user.customClaims?.promotedBy,
        }));

      return {admins};
    } catch (error) {
      throw new HttpsError("internal", `Error listing admins: ${error}`);
    }
  }
);
