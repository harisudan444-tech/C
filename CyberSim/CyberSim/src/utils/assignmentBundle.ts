/**
 * Assignment Bundle format and URL encoding utilities for Instructor Mode.
 * Enables 100% serverless, client-side shareable laboratory assignments.
 */

export interface AssignmentBundle {
  id: string;
  title: string;
  instructor?: string;
  instructions?: string;
  dueDate?: string;
  labIds: string[];
  createdAt: string;
}

/**
 * Encodes an AssignmentBundle into a URL-safe Base64 string.
 */
export function encodeAssignmentBundle(bundle: AssignmentBundle): string {
  try {
    const json = JSON.stringify(bundle);
    if (typeof window !== 'undefined' && typeof window.btoa === 'function') {
      return encodeURIComponent(window.btoa(json));
    }
    return encodeURIComponent(Buffer.from(json, 'utf-8').toString('base64'));
  } catch {
    return '';
  }
}

/**
 * Decodes an AssignmentBundle from a URL query parameter string.
 */
export function decodeAssignmentBundle(encoded: string): AssignmentBundle | null {
  try {
    if (!encoded) return null;
    const decodedUri = decodeURIComponent(encoded);
    let json = '';
    if (typeof window !== 'undefined' && typeof window.atob === 'function') {
      json = window.atob(decodedUri);
    } else {
      json = Buffer.from(decodedUri, 'base64').toString('utf-8');
    }
    const parsed = JSON.parse(json);
    if (parsed && Array.isArray(parsed.labIds) && typeof parsed.title === 'string') {
      return parsed as AssignmentBundle;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Builds a full shareable assignment link.
 */
export function generateAssignmentShareUrl(bundle: AssignmentBundle, origin?: string): string {
  const base = origin || (typeof window !== 'undefined' ? window.location.origin : 'http://localhost:5173');
  const encoded = encodeAssignmentBundle(bundle);
  return `${base}/?bundle=${encoded}`;
}
