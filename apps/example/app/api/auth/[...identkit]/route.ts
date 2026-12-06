import { example } from "@/lib/server/identkit";

const handle = (request: Request) => example.handler(request);

export { handle as GET, handle as POST };
