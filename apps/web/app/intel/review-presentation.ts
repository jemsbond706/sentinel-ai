/** Historical stored reports may predate the API's insufficient-evidence guard. */
export function conclusiveModelReview(review?: { engine: string; enough?: boolean; evidence?: readonly unknown[] }): boolean {
  return review?.engine === "model" && review.enough === true && (review.evidence?.length ?? 0) > 0;
}
