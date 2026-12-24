export const bssnUrl: string;
export function readFeedText(response: Response): Promise<string>;
export function parseBssn(data: unknown): Array<{
  title: string;
  url: string;
  publishedAt: string | null;
  cves: string[];
}>;
