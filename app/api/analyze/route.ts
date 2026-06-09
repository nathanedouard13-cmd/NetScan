import { NextRequest, NextResponse } from "next/server";

export async function POST(req: NextRequest) {
  const { summary } = await req.json();

  const response = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": process.env.ANTHROPIC_API_KEY || "",
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model: "claude-sonnet-4-20250514",
      max_tokens: 300,
      messages: [
        {
          role: "user",
          content: `You are a cybersecurity analyst. Analyze this network log summary and write a 2-3 sentence plain-English threat assessment. Be specific about the threats found. End with one concrete recommendation.

Log summary:
${summary}`,
        },
      ],
    }),
  });

  const data = await response.json();
  const analysis = data.content?.[0]?.text || "Unable to generate analysis.";

  return NextResponse.json({ analysis });
}
